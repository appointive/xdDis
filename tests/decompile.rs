use xddis::{
    analysis::{Options, analyze},
    decompile::{
        Abi, DecompiledFunction, IrExit, ValueType, decompile, decompile_with_abi, lift_ir,
    },
    image::{Image, Mode},
};

#[test]
fn reuses_register_comparisons_across_a_single_control_flow_edge() {
    let c = |bytes| recover(bytes, Mode::X64, Abi::WindowsX64).to_string();
    let shared = c(&[
        0x39, 0xd1, // cmp ecx, edx
        0x72, 0x07, // jb low
        0x0f, 0x94, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3, // return flags.ZF
        0x31, 0xc0, 0xc3, // low: return 0
    ]);
    assert!(
        !shared.contains("__x86_condition") && shared.contains(" == "),
        "{shared}"
    );

    let memory = c(&[
        0x39, 0x11, // cmp [rcx], edx
        0x72, 0x07, 0x0f, 0x94, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3, 0x31, 0xc0, 0xc3,
    ]);
    assert!(
        memory.contains("__x86_condition") && memory.matches("*(uint32_t *)").count() == 1,
        "{memory}"
    );

    let changed = c(&[
        0x39, 0xd1, 0x72, 0x0a, 0x44, 0x89,
        0xc1, // mov ecx, r8d overwrites one comparison operand
        0x0f, 0x94, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3, 0x31, 0xc0, 0xc3,
    ]);
    assert!(changed.contains("__x86_condition"), "{changed}");

    let join = c(&[
        0x85, 0xc9, 0x74, 0x05, // test ecx, ecx; je join
        0x44, 0x39, 0xc2, // cmp edx, r8d produces different flags
        0xeb, 0, // jmp join
        0x0f, 0x94, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3,
    ]);
    assert!(join.contains("__x86_condition"), "{join}");
}

#[test]
fn merges_matching_comparisons_and_only_retains_unmodified_flags() {
    let c = |bytes| recover(bytes, Mode::X64, Abi::WindowsX64).to_string();
    let same_operands = c(&[
        0x45, 0x85, 0xc0, 0x74, 0x04, // test r8d, r8d; jz other
        0x39, 0xd1, 0xeb, 0x02, // cmp ecx, edx; jmp join
        0x39, 0xd1, // other: cmp ecx, edx
        0x0f, 0x94, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3, // join: return ZF
    ]);
    assert!(
        same_operands.contains("arg1 == (uint32_t)arg2"),
        "{same_operands}"
    );
    assert!(
        !same_operands.contains("__x86_condition"),
        "{same_operands}"
    );

    let partial = c(&[
        0x39, 0xd1, 0x72, 0x03, // cmp ecx, edx; jb lower
        0xf9, 0xeb, 0x06, // stc; jmp shared
        0x41, 0xb8, 0x1b, 0, 0, 0, // lower: mov r8d, 27
        0x45, 0x8d, 0x48, 0x01, 0xeb, 0, // shared: lea r9d, [r8+1]; jmp use_flags
        0x0f, 0x94, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3, // use_flags: return ZF
    ]);
    assert!(partial.contains("arg1 == (uint32_t)arg2"), "{partial}");
    assert!(!partial.contains("__x86_condition"), "{partial}");

    let changed_carry = c(&[
        0x39, 0xd1, 0xf9, 0xeb, 0x00, // cmp ecx, edx; stc; jmp use_cf
        0x0f, 0x92, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3, // use_cf: return CF
    ]);
    assert!(
        changed_carry.contains("__x86_condition(\"setb al\")"),
        "{changed_carry}"
    );

    let retained_carry = c(&[
        0x39, 0xd1, 0x41, 0xff, 0xc0, // cmp ecx, edx; inc r8d
        0x0f, 0x92, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3, // return CF
    ]);
    assert!(
        retained_carry.contains("arg1 < (uint32_t)arg2"),
        "{retained_carry}"
    );
    assert!(
        !retained_carry.contains("__x86_condition"),
        "{retained_carry}"
    );

    let branch = c(&[
        0x39, 0xd1, 0xeb, 0, // cmp ecx, edx; jmp use_flags
        0xf8, 0x45, 0x8d, 0x48, 0x01, // use_flags: clc; lea r9d, [r8+1]
        0x74, 0x06, // je equal
        0xb8, 1, 0, 0, 0, 0xc3, // return 1
        0x31, 0xc0, 0xc3, // equal: return 0
    ]);
    assert!(
        branch.contains("if (") && !branch.contains("__x86_condition"),
        "{branch}"
    );
}

#[test]
fn loop_back_edges_must_preserve_the_operands_on_every_iteration() {
    let c = |bytes| recover(bytes, Mode::X64, Abi::WindowsX64).to_string();
    let invariant = c(&[
        0x44, 0x39, 0xc2, 0xeb, 0, // cmp edx, r8d; jmp head
        0xe3, 0x06, // head: jrcxz done
        0x48, 0x8d, 0x49, 0xff, 0xeb, 0xf8, // lea rcx, [rcx-1]; jmp head
        0x0f, 0x94, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3, // done: return ZF
    ]);
    assert!(invariant.contains("arg2 == (uint32_t)arg3"), "{invariant}");
    assert!(!invariant.contains("__x86_condition"), "{invariant}");

    let clobbered = c(&[
        0x44, 0x39, 0xc2, 0xeb, 0, // cmp edx, r8d; jmp head
        0xe3, 0x0c, // head: jrcxz done
        0x48, 0x8d, 0x49, 0xff, // lea rcx, [rcx-1]
        0x41, 0xb8, 1, 0, 0, 0, 0xeb, 0xf2, // mov r8d, 1; jmp head
        0x0f, 0x94, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3, // done: return ZF
    ]);
    assert!(
        clobbered.contains("__x86_condition(\"sete al\")"),
        "{clobbered}"
    );
}

#[test]
fn comparison_flow_stops_at_calls_and_entries_from_outside_the_function() {
    let interrupted = recover(
        &[
            0x39, 0xd1, 0xe8, 9, 0, 0, 0, // cmp ecx, edx; call helper
            0xeb, 0, 0x0f, 0x94, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3, // return unknown ZF
            0xc3, // helper: ret
        ],
        Mode::X64,
        Abi::WindowsX64,
    )
    .to_string();
    assert!(
        interrupted.contains("__x86_condition(\"sete al\")"),
        "{interrupted}"
    );

    let image = Image::raw(
        &[
            0x39, 0xd1, 0xeb, 0, // cmp ecx, edx; jmp join
            0x0f, 0x94, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3, // join: return ZF
            0xeb, 0xf7, // a separate entry that jumps into join
        ],
        Mode::X64,
        0x1000,
    )
    .unwrap();
    let report = analyze(&image, &[0x100b], Options::default()).unwrap();
    let c = decompile_with_abi(&report, Mode::X64, 0x1000, Abi::WindowsX64)
        .unwrap()
        .to_string();
    assert!(c.contains("__x86_condition(\"sete al\")"), "{c}");
}

#[test]
fn lifts_x86_bmi_and_recovers_supported_flag_branches() {
    let code = recover(
        &[
            0xc4, 0xe2, 0xf0, 0xf2, 0xc2, // andn rax, rcx, rdx
            0xc4, 0xe2, 0xf8, 0xf3, 0xc8, // blsr rax, rax
            0xc4, 0xe2, 0xfa, 0xf5, 0xc1, // pext rax, rax, rcx
            0xc4, 0xe2, 0xb2, 0xf7, 0xc0, // sarx rax, rax, r9
            0xc4, 0xe3, 0xfb, 0xf0, 0xc0, 0x11, // rorx rax, rax, 17
            0xc3,
        ],
        Mode::X64,
        Abi::WindowsX64,
    )
    .to_string();
    assert!(!code.contains("__asm("), "{code}");
    for operation in [
        "&",
        "__clear_lowest_bit64(",
        "__pext64(",
        "__sar64(",
        "__ror64(",
    ] {
        assert!(code.contains(operation), "{code}");
    }
    let flags = recover(
        &[
            0xc4, 0xe2, 0xf8, 0xf3, 0xc9, // blsr rax, rcx
            0x72, 0x01, // jb below
            0xc3, 0x31, 0xc0, 0xc3,
        ],
        Mode::X64,
        Abi::WindowsX64,
    )
    .to_string();
    assert!(
        flags.contains("arg1 == 0")
            && !flags.contains("__asm(")
            && !flags.contains("__x86_condition"),
        "{flags}"
    );

    let zero = recover(
        &[
            0xc4, 0xe2, 0xf8, 0xf3, 0x09, 0x74, 0x01, 0xc3, 0x31, 0xc0, 0xc3,
        ], // blsr rax, [rcx]; je
        Mode::X64,
        Abi::WindowsX64,
    )
    .to_string();
    assert!(
        zero.contains("== 0") && !zero.contains("__x86_condition"),
        "{zero}"
    );
    assert_eq!(zero.matches("*(uint64_t *)").count(), 1, "{zero}");

    for bytes in [
        &[
            0xc4, 0xe2, 0xf0, 0xf3, 0xc9, 0x72, 0x01, 0xc3, 0x31, 0xc0, 0xc3,
        ][..], // carry reads the overwritten rcx
        &[
            0xc4, 0xe2, 0xf8, 0xf3, 0xc9, 0x74, 0x01, 0xc3, 0x48, 0x83, 0xd0, 0, 0xc3,
        ][..], // carry is still live on the taken path
    ] {
        let opaque = recover(bytes, Mode::X64, Abi::WindowsX64).to_string();
        assert!(opaque.contains("__asm(\"blsr"), "{opaque}");
    }
}

#[test]
fn recovers_bmi_boolean_and_conditional_register_writes() {
    let boolean = recover(
        &[
            0xc4, 0xe2, 0xf0, 0xf2, 0xc2, 0x0f, 0x94, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3,
        ], // andn; sete al; movzx eax, al; ret
        Mode::X64,
        Abi::WindowsX64,
    )
    .to_string();
    assert!(
        boolean.contains("return (uint32_t)(result == 0);")
            && !boolean.contains("& ~(uint64_t)0xff")
            && !boolean.contains("__x86_condition")
            && !boolean.contains("__asm("),
        "{boolean}"
    );

    let select = recover(
        &[0xc4, 0xe2, 0xf8, 0xf3, 0xc9, 0x48, 0x0f, 0x42, 0xc2, 0xc3], // blsr rax, rcx; cmovb rax, rdx; ret
        Mode::X64,
        Abi::WindowsX64,
    )
    .to_string();
    assert!(
        select.contains("if (arg1 == 0)")
            && !select.contains("__x86_condition")
            && !select.contains("__asm("),
        "{select}"
    );

    for bytes in [
        &[0xc4, 0xe2, 0xf8, 0xf3, 0xc9, 0x48, 0x0f, 0x42, 0x02, 0xc3][..], // cmovb reads memory even when false
        &[
            0xc4, 0xe2, 0xf8, 0xf3, 0xc9, 0x0f, 0x92, 0xc0, 0x48, 0x83, 0xd0, 0, 0xc3,
        ][..], // setb leaves carry live for adc
    ] {
        let opaque = recover(bytes, Mode::X64, Abi::WindowsX64).to_string();
        assert!(opaque.contains("__asm(\"blsr"), "{opaque}");
    }
}

#[test]
fn folds_boolean_widening_only_when_the_same_register_is_replaced() {
    let c = |bytes| recover(bytes, Mode::X64, Abi::WindowsX64).to_string();
    let equal = c(&[0x39, 0xd1, 0x0f, 0x94, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3]);
    assert!(
        equal.contains("return ") && equal.contains(" == ") && !equal.contains("0xff"),
        "{equal}"
    );
    assert!(!equal.contains("__cmp"), "{equal}");
    let memory = c(&[0x39, 0x11, 0x0f, 0x94, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3]);
    assert_eq!(memory.matches("*(uint32_t *)").count(), 1, "{memory}");
    assert!(
        !memory.contains("__cmp") && !memory.contains("__x86_condition"),
        "{memory}"
    );
    let live = c(&[
        0x39, 0xd1, 0x0f, 0x94, 0xc0, 0x0f, 0xb6, 0xc0, 0x11, 0xd0, 0xc3,
    ]);
    assert!(live.contains("__cmp"), "{live}");

    for bytes in [
        &[0x39, 0xd1, 0x0f, 0x94, 0xc1, 0x0f, 0xb6, 0xc1, 0xc3][..], // sete cl; movzx eax, cl
        &[0x39, 0xd1, 0x0f, 0x94, 0xc0, 0x66, 0x0f, 0xb6, 0xc0, 0xc3][..], // sete al; movzx ax, al
    ] {
        let preserved = c(bytes);
        assert!(preserved.contains("0xff"), "{preserved}");
    }
}

#[test]
fn recovered_x86_code_is_visible_without_reusing_pre_gap_register_and_flag_state() {
    let bytes = [
        0x85, 0xc9, // test ecx, ecx
        0xd9, 0xf0, // unsupported f2xm1
        0x74, 0x03, // je 0x1009, condition must be opaque
        0x89, 0xc8, 0xc3, // mov eax, ecx; ret
        0xc3, // ret
    ];
    let image = Image::raw(&bytes, Mode::X64, 0x1000).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    let result = decompile_with_abi(&report, Mode::X64, 0x1000, Abi::WindowsX64).unwrap();
    let recovered = &result.lines[result.recovered_lines.clone()];
    assert!(recovered[0].text.contains("Recovered code"));
    assert!(recovered.iter().any(|line| line.text == "loc_1004:"));
    assert_eq!(result.lines[result.recovered_lines.end].text, "}");
    let text = result.to_string();
    let (before, after) = text
        .split_once("/* Recovered code. Incoming machine state is unknown. */")
        .unwrap();
    assert!(
        before.contains("__decode_gap(0x1002)") && !before.contains("goto loc_1004"),
        "{text}"
    );
    assert!(
        after.contains("loc_1004:") && after.contains("__x86_condition"),
        "{text}"
    );
    assert!(after.contains("rcx") && !after.contains("arg1"), "{text}");
    let ir = lift_ir(&report, Mode::X64, 0x1000, Abi::WindowsX64, None).unwrap();
    assert!(matches!(
        ir.blocks[1].terminator.exit,
        IrExit::DecodeGap {
            resume_at: 0x1004,
            ..
        }
    ));
    assert!(!ir.blocks[1].recovered);
    assert!(
        ir.blocks
            .iter()
            .filter(|block| block.address >= 0x1004)
            .all(|block| block.recovered)
    );
    assert!(
        ir.to_string()
            .contains("Recovered code, incoming state unknown")
    );
}

#[test]
fn c_resume_destination_has_an_anchor_when_its_first_instruction_is_elided() {
    let bytes = [
        0x74, 3, // branch to 0x1005
        0xd6, 0x48, 0xb8, // decode gap
        0x90, 0xc3, // nop; ret
    ];
    let image = Image::raw(&bytes, Mode::X64, 0x1000).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    let code = decompile(&report, Mode::X64, 0x1000).unwrap();
    assert!(
        code.lines
            .iter()
            .any(|line| line.decode_gap.is_some_and(|gap| gap.resume_at == 0x1005))
    );
    assert!(
        code.lines
            .iter()
            .any(|line| line.address == Some(0x1005) && line.text.contains("Resume destination"))
    );
}

fn lift(bytes: &[u8], mode: Mode) -> DecompiledFunction {
    let image = Image::raw(bytes, mode, 0x1000).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    decompile(&report, mode, 0x1000).unwrap()
}

fn recover(bytes: &[u8], mode: Mode, abi: Abi) -> DecompiledFunction {
    let image = Image::raw(bytes, mode, 0x1000).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    decompile_with_abi(&report, mode, 0x1000, abi).unwrap()
}

#[test]
fn recovers_windows_register_argument_and_stack_local_and_folds_return() {
    let output = recover(
        &[
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec,
            0x10, // framed stack with 16-byte allocation
            0x89, 0x4d, 0xfc, 0x8b, 0x45, 0xfc, // local = ecx; eax = local
            0x83, 0xc0, 0x05, 0xc9, 0xc3, // return eax + 5
        ],
        Mode::X64,
        Abi::WindowsX64,
    );
    let code = output.to_string();
    assert_eq!(output.parameters.len(), 1, "{code}");
    assert_eq!(output.parameters[0].value_type, ValueType::Unsigned(32));
    assert_eq!(output.locals.len(), 1, "{code}");
    assert_eq!(output.locals[0].value_type, ValueType::Unsigned(32));
    assert!(code.starts_with("uint32_t entry(uint32_t arg1)"), "{code}");
    assert!(code.contains("local_c = arg1;"), "{code}");
    assert!(code.contains("return") && code.contains("+ 5"), "{code}");
    for register in ["rax", "rcx", "rbp", "rsp"] {
        assert!(!code.contains(register), "{code}");
    }
}

#[test]
fn recovers_pointer_and_stack_arguments_for_explicit_abis() {
    let pointer = recover(&[0x8b, 0x01, 0xc3], Mode::X64, Abi::WindowsX64);
    assert_eq!(pointer.parameters[0].value_type, ValueType::Pointer);
    assert!(
        pointer.to_string().contains("entry(void *arg1)"),
        "{pointer}"
    );
    let stack = recover(
        &[0x55, 0x89, 0xe5, 0x8b, 0x45, 8, 0x5d, 0xc3],
        Mode::X86,
        Abi::X86Stack,
    );
    assert_eq!(stack.parameters[0].location, "stack +0x4");
    assert!(stack.to_string().contains("uint32_t arg1"), "{stack}");
}

#[test]
fn infers_signed_parameter_and_structures_nested_if_without_flags_intrinsic() {
    let output = recover(
        &[
            0x85, 0xff, 0x74, 0x11, // if (edi == 0) return 3
            0x83, 0xfe, 0x01, 0x7e, 0x06, // if (esi <= 1) return 2
            0xb8, 1, 0, 0, 0, 0xc3, 0xb8, 2, 0, 0, 0, 0xc3, 0xb8, 3, 0, 0, 0, 0xc3,
        ],
        Mode::X64,
        Abi::SystemV64,
    );
    let code = output.to_string();
    assert_eq!(output.parameters.len(), 2, "{code}");
    assert_eq!(output.parameters[1].value_type, ValueType::Signed(32));
    assert!(code.contains("        if (arg2 <= 1) {"), "{code}");
    assert!(!code.contains("__cmp"), "{code}");
    assert!(!output.uses_goto, "{code}");
}

#[test]
fn a_read_after_a_call_does_not_identify_an_incoming_argument() {
    let output = recover(
        &[0xe8, 0x40, 0, 0, 0, 0x89, 0xc8, 0xc3],
        Mode::X64,
        Abi::WindowsX64,
    );
    assert!(output.parameters.is_empty(), "{output}");
    assert!(output.to_string().contains("__call("), "{output}");
}

#[test]
fn folds_return_across_multiple_caller_saved_temporaries() {
    let output = recover(
        &[0x89, 0xc8, 0x89, 0xd1, 0x01, 0xc1, 0x89, 0xc8, 0xc3],
        Mode::X64,
        Abi::WindowsX64,
    );
    let code = output.to_string();
    assert!(
        code.contains("arg1") && code.contains("arg2") && code.contains(" + "),
        "{code}"
    );
    assert!(
        !code.contains("rax") && !code.contains("rcx") && !code.contains("rdx"),
        "{code}"
    );
}

#[test]
fn lifts_signed_condition_and_two_return_values() {
    let output = lift(
        &[
            0x83, 0xff, 0x05, // cmp edi, 5
            0x7e, 0x06, // jle 0x100b
            0xb8, 0x2a, 0, 0, 0, 0xc3, // return 42
            0xb8, 0x07, 0, 0, 0, 0xc3, // return 7
        ],
        Mode::X64,
    );
    let code = output.to_string();
    assert!(code.contains("if ((int32_t)((uint32_t)rdi) <= (int32_t)5)"));
    assert!(code.contains("return (uint32_t)7;"));
    assert!(code.contains("return (uint32_t)0x2a;"));
    assert!(code.contains("} else {"));
    assert!(!output.uses_goto);
    assert_eq!(output.opaque_instructions, 0);
    assert_eq!(output.unresolved_conditions, 0);
    assert!(output.lines.iter().any(|line| line.address == Some(0x1003)));
}

#[test]
fn lifts_single_block_loop_using_truncated_register_result() {
    let output = lift(
        &[
            0x83, 0xe9, 0x01, // sub ecx, 1
            0x75, 0xfb, // jne 0x1000
            0x89, 0xc8, 0xc3, // mov eax, ecx; ret
        ],
        Mode::X64,
    );
    let code = output.to_string();
    assert!(code.contains("do {"));
    assert!(code.contains("} while ((uint32_t)rcx != 0);"));
    assert!(!output.uses_goto);
}

#[test]
fn structures_multi_block_loop_and_maps_break_and_continue_to_their_branches() {
    let output = lift(
        &[
            0x85, 0xc9, // 0x1000: test ecx, ecx
            0x74, 0x11, // je exit
            0xff, 0xc9, // dec ecx
            0x85, 0xd2, // test edx, edx
            0x74, 0xf6, // 0x1008: je header
            0x83, 0xf9, 0x03, // cmp ecx, 3
            0x74, 0x04, // 0x100d: je forwarding block
            0x01, 0xc8, // add eax, ecx
            0xeb, 0xed, // jmp header
            0xeb, 0x00, // 0x1013: jmp exit
            0xc3, // 0x1015: ret
        ],
        Mode::X64,
    );
    let code = output.to_string();
    assert!(!output.uses_goto, "{code}");
    assert!(code.contains("while ("), "{code}");
    for (address, text) in [(0x1008, "continue;"), (0x100d, "break;")] {
        assert!(
            output
                .lines
                .iter()
                .any(|line| line.address == Some(address) && line.text.ends_with(text)),
            "{code}"
        );
    }
    assert_eq!(code.matches("return ").count(), 1, "{code}");
}

#[test]
fn structures_nested_loops_with_separate_exit_targets() {
    let output = lift(
        &[
            0x85, 0xc9, // 0x1000: test ecx, ecx
            0x74, 0x12, // je outer exit at 0x1016
            0x44, 0x89, 0xc2, // mov edx, r8d
            0x85, 0xd2, // 0x1007: test edx, edx
            0x74, 0x07, // je outer latch at 0x1012
            0xff, 0xca, // dec edx
            0x01, 0xd0, // add eax, edx
            0x90, // nop
            0xeb, 0xf5, // jmp inner header
            0xff, 0xc9, // 0x1012: dec ecx
            0xeb, 0xea, // jmp outer header
            0xc3, // 0x1016: ret
        ],
        Mode::X64,
    );
    let code = output.to_string();
    assert!(!output.uses_goto, "{code}");
    assert_eq!(code.matches("while (").count(), 2, "{code}");
    assert!(code.contains("\n        while ("), "{code}");
}

#[test]
fn reconstructs_a_for_loop_with_a_recovered_register_index() {
    let bytes = [
        0x31, 0xc0, // xor eax, eax
        0x45, 0x31, 0xc0, // xor r8d, r8d
        0x41, 0x39, 0xc8, // cmp r8d, ecx
        0x73, 0x08, // jae exit
        0x44, 0x01, 0xc0, // add eax, r8d
        0x41, 0xff, 0xc0, // inc r8d
        0xeb, 0xf3, // jmp comparison
        0xc3, // exit
    ];
    let output = recover(&bytes, Mode::X64, Abi::WindowsX64);
    let code = output.to_string();
    assert!(code.contains("for (uint64_t i ="), "{code}");
    assert!(code.contains("i + 1") && !code.contains("r8"), "{code}");
    assert!(
        output
            .locals
            .iter()
            .any(|variable| variable.name == "i" && variable.location == "r8 (loop index)")
    );
    assert!(!output.uses_goto, "{code}");
    assert!(
        output
            .lines
            .iter()
            .any(|line| { line.address == Some(0x1008) && line.text.contains("for (") })
    );
}

#[test]
fn structures_distinct_loop_exits_that_rejoin_before_a_return() {
    let bytes = [
        0x31, 0xc0, // xor eax, eax
        0x45, 0x31, 0xc0, // xor r8d, r8d
        0x41, 0x39, 0xc8, // cmp r8d, ecx
        0x73, 0x14, // jae normal exit at 0x101e
        0x41, 0x39, 0xd0, // cmp r8d, edx
        0x74, 0x08, // je alternate exit at 0x1017
        0x44, 0x01, 0xc0, // add eax, r8d
        0x41, 0xff, 0xc0, // inc r8d
        0xeb, 0xee, // jmp header at 0x1005
        0xb8, 0x07, 0, 0, 0, // mov eax, 7
        0xeb, 0x03, // jmp join at 0x1021
        0x83, 0xc0, 0x01, // add eax, 1
        0xc3, // join: ret
    ];
    let output = recover(&bytes, Mode::X64, Abi::WindowsX64);
    let code = output.to_string();
    assert!(!output.uses_goto, "{code}");
    assert!(code.contains("for (uint64_t i ="), "{code}");
    assert!(
        code.contains("exit_path") && code.contains("} else {"),
        "{code}"
    );
    assert_eq!(code.matches("return ").count(), 1, "{code}");
    assert!(
        output
            .lines
            .iter()
            .any(|line| { line.address == Some(0x100d) && line.text.trim() == "break;" })
    );
}

#[test]
fn preserves_the_first_iteration_for_a_counter_tested_at_the_bottom() {
    let bytes = [
        0x31, 0xc0, // xor eax, eax
        0x41, 0xb8, 2, 0, 0, 0, // mov r8d, 2
        0x44, 0x01, 0xc0, // add eax, r8d
        0x85, 0xd2, // test edx, edx
        0x74, 0x08, // je exit at 0x1017
        0x41, 0xff, 0xc0, // inc r8d
        0x41, 0x39, 0xc8, // cmp r8d, ecx
        0x72, 0xf1, // jb loop body at 0x1008
        0xc3, // exit
    ];
    let output = recover(&bytes, Mode::X64, Abi::WindowsX64);
    let code = output.to_string();
    assert!(!output.uses_goto, "{code}");
    assert!(code.contains("for (uint64_t i ="), "{code}");
    assert!(
        code.contains("= true;") && code.contains(" || (") && code.contains("= false"),
        "{code}"
    );
    assert!(
        output
            .lines
            .iter()
            .any(|line| { line.address == Some(0x1015) && line.text.contains(" || (") })
    );
}

#[test]
fn recovers_two_lanes_from_a_strided_single_block_and_keeps_sparse_accesses_explicit() {
    let mut bytes = [
        0x31, 0xc0, // xor eax, eax
        0x45, 0x31, 0xc0, // xor r8d, r8d
        0x42, 0x03, 0x04, 0x81, // add eax, [rcx + r8*4]
        0x42, 0x03, 0x44, 0x81, 4, // add eax, [rcx + r8*4 + 4]
        0x49, 0x83, 0xc0, 2, // add r8, 2
        0x49, 0x39, 0xd0, // cmp r8, rdx
        0x72, 0xee, // jb back to 0x1005
        0xc3,
    ];
    let output = recover(&bytes, Mode::X64, Abi::WindowsX64);
    let code = output.to_string();
    assert!(
        code.contains("2 consecutive elements per iteration"),
        "{code}"
    );
    assert!(code.contains("for (uint64_t i = 0"), "{code}");
    assert!(
        code.contains("i += 2") && code.contains("(i + 1) * 4"),
        "{code}"
    );
    assert!(!code.contains("(uint64_t)i"), "{code}");
    assert!(code.contains("(uint32_t)"), "{code}");
    assert!(!output.uses_goto);

    bytes[13] = 8;
    let sparse = recover(&bytes, Mode::X64, Abi::WindowsX64).to_string();
    assert!(!sparse.contains("Unrolled loop"), "{sparse}");
}

#[test]
fn recognizes_a_pointer_advance_between_the_two_accesses() {
    let output = recover(
        &[
            0x31, 0xc0, // xor eax, eax
            0x03, 0x01, // add eax, [rcx]
            0x48, 0x83, 0xc1, 8, // add rcx, 8
            0x03, 0x41, 0xfc, // add eax, [rcx - 4]
            0x48, 0x39, 0xd1, // cmp rcx, rdx
            0x72, 0xf2, // jb 0x1002
            0xc3,
        ],
        Mode::X64,
        Abi::WindowsX64,
    );
    let code = output.to_string();
    assert!(
        code.contains("2 consecutive elements per iteration"),
        "{code}"
    );
    let addresses: Vec<_> = output
        .lines
        .iter()
        .filter_map(|line| line.address)
        .collect();
    let at = |address| {
        addresses
            .iter()
            .position(|&found| found == address)
            .unwrap()
    };
    assert!(at(0x1002) < at(0x1004) && at(0x1004) < at(0x1008), "{code}");
}

#[test]
fn folds_descending_additions_into_an_indexed_loop_and_maps_every_address() {
    let output = recover(
        &[
            0x8b, 0x41, 0x14, // mov eax, [rcx + 20]
            0x03, 0x41, 0x10, // add eax, [rcx + 16]
            0x03, 0x41, 0x0c, // add eax, [rcx + 12]
            0x03, 0x41, 0x08, // add eax, [rcx + 8]
            0x03, 0x41, 0x04, // add eax, [rcx + 4]
            0x03, 0x01, // add eax, [rcx]
            0xc3,
        ],
        Mode::X64,
        Abi::WindowsX64,
    );
    let code = output.to_string();
    assert!(code.contains("Unrolled reduction"), "{code}");
    assert!(
        code.contains("for (int64_t i = 4; i >=") && code.contains("--i"),
        "{code}"
    );
    for address in [0x1006, 0x1009, 0x100c] {
        assert_eq!(output.display_address(address), 0x1003, "{code}");
    }
    assert!(output.lines.iter().any(|line| line.address == Some(0x1003)));
}

#[test]
fn structures_a_rotated_tail_reached_through_either_the_test_or_the_body() {
    let output = lift(
        &[
            0x85, 0xc9, // test ecx, ecx
            0x74, 0x02, // je 0x1006
            0xeb, 0x04, // jmp 0x100a
            0x85, 0xd2, // test edx, edx
            0x74, 0x04, // je exit
            0xff, 0xc0, // 0x100a: inc eax
            0xeb, 0xf8, // jmp 0x1006
            0xc3, // exit
        ],
        Mode::X64,
    );
    let code = output.to_string();
    assert!(!output.uses_goto, "{code}");
    assert!(code.contains("while ("), "{code}");
    assert!(output.lines.iter().any(|line| line.address == Some(0x100a)));
}

#[test]
fn keeps_gotos_for_a_cycle_with_two_conditional_entries() {
    let output = lift(
        &[
            0x85, 0xc9, // test ecx, ecx
            0x74, 0x02, // je 0x1006
            0xeb, 0x04, // jmp 0x100a
            0x85, 0xd2, // test edx, edx
            0x74, 0x04, // je exit
            0xff, 0xc0, // 0x100a: inc eax
            0x75, 0xf8, // jne 0x1006, or exit
            0xc3,
        ],
        Mode::X64,
    );
    let code = output.to_string();
    assert!(output.uses_goto, "{code}");
    assert!(
        code.contains("goto loc_1006;") && code.contains("goto loc_100a;"),
        "{code}"
    );
}

#[test]
fn lifts_subtraction_borrow_with_the_original_operands() {
    let output = recover(
        &[
            0x48, 0x89, 0xc8, // mov rax, rcx
            0x48, 0x29, 0xd0, // sub rax, rdx
            0x73, 0x01, // jae 0x1009
            0xc3, 0xc3,
        ],
        Mode::X64,
        Abi::WindowsX64,
    );
    let code = output.to_string();
    assert!(code.contains("(uint64_t)arg1 >= (uint64_t)arg2"), "{code}");
    assert_eq!(output.unresolved_conditions, 0, "{code}");
    assert!(
        code.contains("rax - arg2") || code.contains("result - arg2"),
        "{code}"
    );
}

#[test]
fn recognises_simd_lanes_and_lifts_the_vector_body() {
    let output = recover(
        &[
            0x31, 0xc0, // xor eax, eax
            0xc5, 0xf9, 0xef, 0xc0, // vpxor xmm0, xmm0, xmm0
            0xf3, 0x0f, 0x6f, 0x0c, 0x81, // movdqu xmm1, [rcx + rax*4]
            0x66, 0x0f, 0xfe, 0xc1, // paddd xmm0, xmm1
            0x48, 0x83, 0xc0, 4, // add rax, 4
            0x48, 0x39, 0xd0, // cmp rax, rdx
            0x72, 0xee, // jb back to 0x1006
            0x66, 0x0f, 0x7e, 0xc0, // movd eax, xmm0
            0xc3,
        ],
        Mode::X64,
        Abi::WindowsX64,
    );
    let code = output.to_string();
    assert!(
        code.contains("128-bit vectors, 4 x 32-bit elements"),
        "{code}"
    );
    assert!(
        code.contains("__simd_set128z") && code.contains("__simd_add_u32_128"),
        "{code}"
    );
    assert!(
        code.contains("__simd_loadu128") && code.contains("__simd_low32"),
        "{code}"
    );
    assert!(!output.uses_goto);
}

#[test]
fn lifts_a_masked_float_loop_and_keeps_its_memory_reads_conditional() {
    let output = recover(
        &[
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x8b, 0x45, 0x30, // frame and count
            0x48, 0x85, 0xc0, 0x74, 0x2a, 0x45, 0x31, 0xd2, 0xc4, 0xc1, 0x78, 0x90,
            0x09, // kmovw k1, word ptr [r9]
            0x62, 0xb1, 0x7c, 0xc9, 0x10, 0x04, 0x92, // vmovups zmm0{k1}{z}, [rdx+r10*4]
            0x62, 0x91, 0x7c, 0xc9, 0x58, 0x04, 0x90, // vaddps zmm0{k1}{z}, zmm0, [r8+r10*4]
            0x62, 0xb1, 0x7c, 0x48, 0x11, 0x04, 0x91, // vmovups [rcx+r10*4], zmm0
            0x49, 0x83, 0xc2, 0x10, 0x49, 0x83, 0xc1, 0x02, // advance both cursors
            0x49, 0x39, 0xc2, 0x72, 0xd9, 0x5d, 0xc5, 0xf8, 0x77, 0xc3,
        ],
        Mode::X64,
        Abi::WindowsX64,
    );
    let code = output.to_string();
    assert!(
        code.contains("Masked SIMD loop: 512-bit vectors, up to 16 float elements"),
        "{code}"
    );
    assert!(
        code.contains("float *arg1, const float *arg2, const float *arg3, const uint16_t *arg4"),
        "{code}"
    );
    assert!(code.contains("r9 = (uint64_t)arg4;"), "{code}");
    assert!(code.contains("__simd_maskz_add_f32_512(__k1,"), "{code}");
    assert_eq!(
        code.matches("__simd_maskz_loadu_f32_512").count(),
        2,
        "{code}"
    );
    assert!(
        code.contains("__simd_storeu_f32_512") && !code.contains("__asm"),
        "{code}"
    );
}

#[test]
fn distinguishes_a_merging_double_operation_from_a_masked_store() {
    let output = recover(
        &[
            0x62, 0xf1, 0xf5, 0x49, 0x5e, 0x02, // vdivpd zmm0{k1}, zmm1, [rdx]
            0x62, 0xf1, 0xfd, 0x49, 0x11, 0x01, // vmovupd [rcx]{k1}, zmm0
            0xc3,
        ],
        Mode::X64,
        Abi::WindowsX64,
    );
    let code = output.to_string();
    assert!(
        code.contains("__simd_mask_div_f64_512(__simd_low512(__v0), __k1,"),
        "{code}"
    );
    assert!(
        code.contains("__simd_maskz_loadu_f64_512((const double *)"),
        "{code}"
    );
    assert!(
        code.contains("__simd_mask_storeu_f64_512((double *)"),
        "{code}"
    );
}

#[test]
fn infers_float_pointer_types_through_pointer_differences() {
    let output = recover(
        &[
            0x48, 0x89, 0xc8, // mov rax, rcx
            0x48, 0x29, 0xc2, // sub rdx, rax
            0x0f, 0x10, 0x04, 0x02, // movups xmm0, [rdx+rax]
            0x0f, 0x11, 0x00, // movups [rax], xmm0
            0xc3,
        ],
        Mode::X64,
        Abi::WindowsX64,
    );
    let code = output.to_string();
    assert!(code.contains("(float *arg1, const float *arg2)"), "{code}");
    assert!(
        code.contains("__simd_loadu_f32_128") && code.contains("__simd_storeu_f32_128"),
        "{code}"
    );
}

#[test]
fn types_bitwise_loads_and_stores_from_packed_float_arithmetic() {
    let cases: &[(&[u8], &str, &str, &str)] = &[
        (
            &[
                0xf2, 0x0f, 0x10, 0x02, // movsd xmm0, [rdx]
                0x0f, 0x58, 0xc0, // addps xmm0, xmm0
                0xf2, 0x0f, 0x11, 0x01, // movsd [rcx], xmm0
                0xc3,
            ],
            "(float *arg1, const float *arg2)",
            "__simd_loadu_f32_64",
            "__simd_storeu_f32_64",
        ),
        (
            &[
                0x0f, 0x10, 0x02, // movups xmm0, [rdx]
                0x66, 0x0f, 0x58, 0xc0, // addpd xmm0, xmm0
                0x0f, 0x11, 0x01, // movups [rcx], xmm0
                0xc3,
            ],
            "(double *arg1, const double *arg2)",
            "__simd_loadu_f64_128",
            "__simd_storeu_f64_128",
        ),
    ];
    for &(bytes, signature, load, store) in cases {
        let code = recover(bytes, Mode::X64, Abi::WindowsX64).to_string();
        assert!(code.contains(signature), "{code}");
        assert!(code.contains(load) && code.contains(store), "{code}");
    }
}

#[test]
fn structures_a_loop_that_widens_float_elements_to_double() {
    let code = recover(
        &[
            0x31, 0xc0, // xor eax, eax
            0xc5, 0xfc, 0x5a, 0x04, 0x82, // vcvtps2pd ymm0, [rdx+rax*4]
            0xc5, 0xfc, 0x11, 0x04, 0xc1, // vmovups [rcx+rax*8], ymm0 carries four doubles
            0x48, 0x83, 0xc0, 4, // add rax, 4
            0x4c, 0x39, 0xc0, // cmp rax, r8
            0x72, 0xed, // jb loop
            0xc3,
        ],
        Mode::X64,
        Abi::WindowsX64,
    )
    .to_string();
    assert!(code.contains("double *arg1, const float *arg2"), "{code}");
    assert!(
        code.contains("4 double elements per iteration (float to double)"),
        "{code}"
    );
    assert!(
        code.contains("__simd_cvt_f32_to_f64_x4(__simd_loadu_f32_128"),
        "{code}"
    );
    assert!(
        !code.contains("__asm(") && !code.contains("goto "),
        "{code}"
    );
}

#[test]
fn recovers_float_stores_after_packaging_narrowed_sse2_values() {
    let code = recover(
        &[
            0x66, 0x0f, 0x5a, 0x02, // cvtpd2ps xmm0, [rdx]
            0x66, 0x0f, 0x5a, 0x4a, 0x10, // cvtpd2ps xmm1, [rdx+16]
            0x66, 0x0f, 0x14, 0xc1, // unpcklpd xmm0, xmm1 copies both float pairs
            0x66, 0x0f, 0x11, 0x01, // movupd [rcx], xmm0
            0xc3,
        ],
        Mode::X64,
        Abi::WindowsX64,
    )
    .to_string();
    assert!(code.contains("float *arg1, const double *arg2"), "{code}");
    assert!(code.contains("__simd_interleave_low64_128"), "{code}");
    assert!(code.contains("__simd_storeu_f32_128"), "{code}");
}

#[test]
fn retains_masked_memory_and_truncation_in_simd_conversions() {
    let code = recover(
        &[
            0x62, 0xc1, 0xfd, 0x9a, 0x5a, 0x4a,
            0x03, // vcvtpd2ps xmm17{k2}{z}, [r10+24]{1to2}
            0x62, 0x51, 0xfd, 0x9f, 0xe6, 0xee, // vcvttpd2dq ymm13{k7}{z}, zmm14, {sae}
            0x62, 0x81, 0xfd, 0x5a, 0x5a, 0xcb, // vcvtpd2ps ymm17{k2}, zmm27, {ru-sae}
            0xc3,
        ],
        Mode::X64,
        Abi::WindowsX64,
    )
    .to_string();
    assert!(
        code.contains("__simd_maskz_cvt_f64_to_f32_x2(__k2, __simd_maskz_broadcast_f64_128"),
        "{code}"
    );
    assert!(
        code.contains("__simd_maskz_trunc_f64_to_i32_x8(__k7, __simd_low512(__v14), __SIMD_SAE)"),
        "{code}"
    );
    assert!(code.contains("__simd_mask_cvt_f64_to_f32_x8(__simd_low256(__v17), __k2, __simd_low512(__v27), __SIMD_RU_SAE)"), "{code}");
    assert!(!code.contains("__asm("), "{code}");
}

#[test]
fn folds_an_avx512_mask_test_into_the_branch() {
    let output = recover(
        &[
            0xc5, 0xf8, 0x92, 0xc9, // kmovw k1, ecx
            0xc5, 0xf8, 0x98, 0xc9, // kortestw k1, k1
            0x74, 6, // je empty
            0xb8, 1, 0, 0, 0, 0xc3, // return 1
            0x31, 0xc0, 0xc3, // return 0
        ],
        Mode::X64,
        Abi::WindowsX64,
    );
    let code = output.to_string();
    assert!(code.contains("(uint16_t)__k1 == 0"), "{code}");
    assert!(
        !code.contains("__mask_ortest") && !code.contains("__x86_condition"),
        "{code}"
    );
}

#[test]
fn recognises_an_unrolled_iteration_across_an_early_exit_block() {
    let output = recover(
        &[
            0x31, 0xc0, // xor eax, eax
            0x45, 0x31, 0xc0, // xor r8d, r8d
            0x42, 0x03, 0x04, 0x81, // add eax, [rcx + r8*4]
            0x45, 0x85, 0xc9, // test r9d, r9d
            0x74, 0x0e, // je exit
            0x42, 0x03, 0x44, 0x81, 4, // add eax, [rcx + r8*4 + 4]
            0x49, 0x83, 0xc0, 2, // add r8, 2
            0x49, 0x39, 0xd0, // cmp r8, rdx
            0x72, 0xe9, // jb back to 0x1005
            0xc3,
        ],
        Mode::X64,
        Abi::WindowsX64,
    );
    let code = output.to_string();
    assert!(
        code.contains("2 consecutive elements per complete iteration"),
        "{code}"
    );
    assert!(code.contains("break;") && code.contains("i += 2"), "{code}");
    assert!(!output.uses_goto);
}

#[test]
fn preserves_untranslated_instructions_unknown_conditions_and_gotos() {
    let output = lift(
        &[
            0xf3, 0xa4, // rep movsb
            0x75, 0x01, // jne 0x1005, a returning block
            0xc3, // ret
            0xeb, 0xf9, // back to 0x1000
        ],
        Mode::X86,
    );
    let code = output.to_string();
    assert!(code.contains("__asm(\"rep movs"), "{code}");
    assert!(code.contains("__x86_condition("));
    assert_eq!(output.opaque_instructions, 1);
    assert_eq!(output.unresolved_conditions, 1);

    let cycle = lift(&[0xeb, 0xfe], Mode::X86);
    assert!(cycle.uses_goto);
    assert!(cycle.to_string().contains("goto loc_1000;"));
}

#[test]
fn preserves_high_byte_writes_and_stack_cleanup_for_x86() {
    let output = lift(&[0xb4, 0x07, 0xc2, 0x04, 0], Mode::X86);
    let code = output.to_string();
    assert!(code.starts_with("uint32_t"));
    assert!(code.contains("eax = (eax & ~(uint32_t)0xff00)"));
    assert!(code.contains("<< 8"));
    assert!(code.contains("__ret_cleanup(4);\n    return eax;"));
}

#[test]
fn c_structures_a_test_across_an_unrelated_move_and_call_but_ir_preserves_it() {
    let bytes = [
        0x85, 0xc0, // test eax, eax
        0xb9, 3, 0, 0, 0, // mov ecx, 3
        0x74, 5, // je 0x100e
        0xe8, 0x20, 0, 0, 0, // call outside the function
        0xc3,
    ];
    let image = Image::raw(&bytes, Mode::X64, 0x1000).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    let c = decompile_with_abi(&report, Mode::X64, 0x1000, Abi::WindowsX64)
        .unwrap()
        .to_string();
    assert!(
        !c.contains("__test") && !c.contains("__x86_condition"),
        "{c}"
    );
    assert!(c.contains("rax") && c.contains("rcx = (uint32_t)3"), "{c}");
    let ir = lift_ir(&report, Mode::X64, 0x1000, Abi::WindowsX64, None).unwrap();
    assert!(
        ir.blocks[0].operations[0]
            .text
            .starts_with("flags = test.32")
    );
    assert_eq!(ir.blocks[0].operations[0].address, 0x1000);
    assert!(matches!(
        ir.blocks[0].terminator.exit,
        IrExit::Branch {
            taken: 0x100e,
            other: 0x1009,
            ..
        }
    ));

    let mut overwritten = bytes;
    overwritten[2] = 0xb8; // mov eax, 3 overwrites an operand of the test.
    let c = recover(&overwritten, Mode::X64, Abi::WindowsX64).to_string();
    assert!(
        c.contains("__test32") && c.contains("__x86_condition"),
        "{c}"
    );
}

#[test]
fn native_width_addresses_do_not_need_a_second_integer_cast() {
    let output = recover(
        &[
            0x48, 0x83, 0xec, 0x20, // sub rsp, 0x20
            0xc7, 0x44, 0x24, 0x10, 5, 0, 0, 0, // mov [rsp+0x10], 5
            0x48, 0x8d, 0x44, 0x24, 0x10, // lea rax, [rsp+0x10]
            0x48, 0x83, 0xc4, 0x20, 0xc3, // add rsp, 0x20; ret
        ],
        Mode::X64,
        Abi::WindowsX64,
    );
    let c = output.to_string();
    assert!(c.contains("return (uintptr_t)&"), "{c}");
    assert!(!c.contains("(uint64_t)((uintptr_t)"), "{c}");
}

#[test]
fn native_word_moves_keep_typed_stack_values_without_a_redundant_cast() {
    let c = recover(
        &[
            0x48, 0x83, 0xec, 0x20, // sub rsp, 0x20
            0x48, 0x89, 0x4c, 0x24, 0x10, // mov [rsp+0x10], rcx
            0x48, 0x8b, 0x44, 0x24, 0x10, // mov rax, [rsp+0x10]
            0x48, 0x83, 0xc4, 0x20, 0xc3,
        ],
        Mode::X64,
        Abi::WindowsX64,
    )
    .to_string();
    assert!(c.contains("return local_10;"), "{c}");
}

#[test]
fn c_lifts_an_adjacent_memory_compare_without_repeating_the_load() {
    let bytes = [0x48, 0x83, 0x39, 0, 0x7c, 1, 0xc3, 0xc3]; // cmp qword [rcx], 0; jl
    let c = recover(&bytes, Mode::X64, Abi::WindowsX64).to_string();
    assert!(c.contains("if (") && c.contains("(int64_t)"), "{c}");
    assert_eq!(c.matches("*(uint64_t *)").count(), 1, "{c}");
    assert!(
        !c.contains("__cmp") && !c.contains("__x86_condition"),
        "{c}"
    );
}
