use std::path::Path;
use xddis::{
    analysis::{Options, analyze},
    debug::DebugSymbols,
    decompile::{Abi, RiscVInput, RiscVStackArgumentSource, decompile_with_debug, lift_ir},
    image::Image,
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
            (extra.offset, payload.offset, narrow.offset),
            (0, word, 2 * word)
        );
        assert_eq!(
            (extra.width, payload.width, narrow.width),
            (32, mode.bitness(), 16)
        );
        assert_eq!(
            extra.source,
            Some(RiscVStackArgumentSource::Constant { value: 0x89ab_cdef })
        );
        assert!(
            extra.entry_offset.unwrap() < 0 && payload.source.is_none() && narrow.source.is_none()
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
                    .is_some_and(|access| Some(access.offset) == extra.entry_offset)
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
                argument.source,
                Some(RiscVStackArgumentSource::Incoming {
                    offset: index as i64 * word,
                    width: argument.width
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
            assert_eq!(argument.entry_offset, Some(offset));
            assert_eq!(
                argument.source,
                Some(RiscVStackArgumentSource::Incoming {
                    offset,
                    width: argument.width
                })
            );
            assert!(tail.riscv_inputs.contains(&RiscVInput::Stack {
                offset,
                width: argument.width,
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
            call.stack_arguments[0].source,
            Some(RiscVStackArgumentSource::Constant { value: 0x55 })
        );
        assert_eq!(call.stack_arguments[2].source, None);
        let c = pseudocode("join_stack").to_string();
        assert!(
            c.contains("0x55U") && c.contains("__read16(__stack_address("),
            "{path}\n{c}"
        );
    }
}

#[test]
fn reduced_register_elf_does_not_use_the_eight_register_signature() {
    let (path, bytes) = FIXTURES[0];
    let mut bytes = bytes.to_vec();
    // e_flags in the ELF32 header. Mark this test copy as using the reduced ABI.
    bytes[36] |= object::elf::EF_RISCV_RVE as u8;
    let image = Image::parse(&bytes).unwrap();
    let mode = image.mode;
    let debug = DebugSymbols::load_for_mode(Path::new(path), &bytes, None, mode)
        .unwrap()
        .unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    let entry = debug.address("call_stack").unwrap().unwrap();
    let ir = lift_ir(&report, mode, entry, Abi::Unknown, Some(&debug)).unwrap();
    let ops = ir.blocks.iter().flat_map(|block| &block.operations);
    assert!(
        ops.clone()
            .any(|operation| operation.text == "call consume_stack")
    );
    assert!(
        !ops.into_iter()
            .any(|operation| operation.riscv_call.is_some())
    );
}
