use std::path::Path;
use xddis::{
    analysis::{Options, analyze},
    debug::DebugSymbols,
    decompile::{Abi, RiscVInput, decompile_with_debug, lift_ir},
    image::Image,
};

// For both widths, cross-compile the source with Clang -O2 -ffreestanding -fPIC.
// Use -g for callers.c and callees.c, and -g0 for libc.c and nodbg.c.
// Build nodbg.c with -fno-optimize-sibling-calls -fomit-frame-pointer.
// Link libc.c with LLD -shared --no-relax --soname=libc.so.6 --version-script=libc.map,
// then link the other objects and that test library with LLD -shared --no-relax.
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
