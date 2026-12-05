use xddis::{
    analysis::{Options, analyze},
    decompile::{
        Abi, Arm64Address, Arm64Effect, Arm64Input, Arm64Operand, Arm64Predicate, Arm64Register,
        Arm64Result, Arm64StackAccess, IrExit, IrFunction, lift_ir,
    },
    image::{Image, Mode},
};

const BASE: u64 = 0x4000;

fn arm64_ir(words: &[u32]) -> IrFunction {
    let bytes: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let image = Image::raw(&bytes, Mode::Arm64, BASE).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    lift_ir(&report, image.mode, BASE, Abi::Unknown, None).unwrap()
}

#[test]
fn aarch64_ir_recovers_frame_accesses_and_observed_inputs() {
    let ir = arm64_ir(&[
        0xd503_233f, // paciasp
        0xa9be_7bfd, // stp x29, x30, [sp, #-32]!
        0x9100_03fd, // mov x29, sp
        0x2902_07e0, // stp w0, w1, [sp, #16]
        0xb940_23a9, // ldr w9, [x29, #32]
        0x2945_2fea, // ldp w10, w11, [sp, #40]
        0x0b00_0120, // add w0, w9, w0
        0x0b0a_0000, // add w0, w0, w10
        0xa8c2_7bfd, // ldp x29, x30, [sp], #32
        0xd65f_0fff, // retab
    ]);
    assert_eq!(
        ir.arm64_inputs,
        [
            Arm64Input::Register {
                register: 0,
                width: 32,
                first_use: BASE + 12
            },
            Arm64Input::Register {
                register: 1,
                width: 32,
                first_use: BASE + 12
            },
            Arm64Input::Stack {
                offset: 0,
                width: 32,
                first_use: BASE + 16
            },
            Arm64Input::Stack {
                offset: 8,
                width: 32,
                first_use: BASE + 20
            },
            Arm64Input::Stack {
                offset: 12,
                width: 32,
                first_use: BASE + 20
            },
        ]
    );
    let block = &ir.blocks[0];
    let access = |index: usize| block.operations[index].arm64_stack_access.unwrap();
    assert_eq!(
        access(1),
        Arm64StackAccess {
            offset: -32,
            width: 64,
            count: 2
        }
    );
    assert_eq!(
        access(3),
        Arm64StackAccess {
            offset: -16,
            width: 32,
            count: 2
        }
    );
    assert_eq!(
        access(4),
        Arm64StackAccess {
            offset: 0,
            width: 32,
            count: 1
        }
    );
    assert_eq!(
        access(5),
        Arm64StackAccess {
            offset: 8,
            width: 32,
            count: 2
        }
    );
    assert_eq!(access(8), access(1));
    assert_eq!(
        block.terminator.arm64_result,
        Some(Arm64Result {
            width: 32,
            constant: None
        })
    );
    let text = ir.to_string();
    assert!(text.contains("Observed AArch64 integer inputs (w0, w1, stack[0x0].32"));
    assert!(text.contains("[entry_sp - 0x20].64 × 2"));
    assert!(text.contains("Integer result candidate w0"));
    let json = serde_json::to_value(ir).unwrap();
    assert_eq!(json["arm64_inputs"][2]["offset"], 0);
    assert_eq!(
        json["blocks"][0]["operations"][8]["arm64_stack_access"]["offset"],
        -32
    );
    assert_eq!(json["blocks"][0]["terminator"]["arm64_result"]["width"], 32);
}

#[test]
fn aarch64_ir_joins_return_candidates_and_partial_stack_writes() {
    let mut branch = [
        0x3500_0061, // cbnz w1, alternate
        0x5280_00e0, // mov w0, #7
        0x1400_0002, // b done
        0x5280_00e0, // alternate: mov w0, #7
        0xd65f_03c0, // done: ret
    ];
    for (alternate, expected) in [
        (
            0x5280_00e0,
            Some(Arm64Result {
                width: 32,
                constant: Some(7),
            }),
        ),
        (
            0x5280_0100,
            Some(Arm64Result {
                width: 32,
                constant: None,
            }),
        ),
        (0xd503_201f, None),
    ] {
        branch[3] = alternate;
        let ir = arm64_ir(&branch);
        assert_eq!(
            ir.arm64_inputs,
            [Arm64Input::Register {
                register: 1,
                width: 32,
                first_use: BASE
            }]
        );
        assert_eq!(ir.blocks.last().unwrap().terminator.arm64_result, expected);
    }

    let ir = arm64_ir(&[
        0x3500_0043, // cbnz w3, read
        0xb900_03e0, // str w0, [sp]
        0x2940_0be0, // read: ldp w0, w2, [sp]
        0xd65f_03c0, // ret
    ]);
    assert_eq!(
        ir.arm64_inputs,
        [
            Arm64Input::Register {
                register: 0,
                width: 32,
                first_use: BASE + 4
            },
            Arm64Input::Register {
                register: 3,
                width: 32,
                first_use: BASE
            },
            Arm64Input::Stack {
                offset: 4,
                width: 32,
                first_use: BASE + 8
            },
        ]
    );
}

#[test]
fn aarch64_ir_drops_stale_inputs_and_results_at_calls_and_gaps() {
    let ir = arm64_ir(&[
        0x5280_0540, // mov w0, #42
        0xd63f_00c0, // blr x6
        0x1100_0c29, // add w9, w1, #3
        0xb940_03e9, // ldr w9, [sp]
        0xd65f_03c0, // ret
    ]);
    assert_eq!(
        ir.arm64_inputs,
        [Arm64Input::Register {
            register: 6,
            width: 64,
            first_use: BASE + 4
        }]
    );
    let block = ir.blocks.last().unwrap();
    assert_eq!(
        block
            .operations
            .last()
            .unwrap()
            .arm64_stack_access
            .unwrap()
            .offset,
        0
    );
    assert!(block.terminator.arm64_result.is_none());

    let ir = arm64_ir(&[
        0xa9bf_7bfd, // stp x29, x30, [sp, #-16]!
        0x5280_0120, // mov w0, #9
        0xffff_ffff, // unknown
        0xb940_13e9, // ldr w9, [sp, #16]
        0x0b09_0049, // add w9, w2, w9
        0xa8c1_7bfd, // ldp x29, x30, [sp], #16
        0xd65f_03c0, // ret
    ]);
    assert!(
        ir.blocks
            .iter()
            .any(|block| matches!(block.terminator.exit, IrExit::DecodeGap { .. }))
    );
    let recovered = ir.blocks.last().unwrap();
    assert!(recovered.recovered);
    assert!(
        recovered
            .operations
            .iter()
            .all(|op| op.arm64_stack_access.is_none())
    );
    assert!(ir.arm64_inputs.is_empty());
    assert!(recovered.terminator.arm64_result.is_none());
}

#[test]
fn aarch64_ir_lifts_scalar_values_memory_and_conditions() {
    // Clang-assembled A64 encodings. The two unpredictable transfers are raw words.
    let words: [u32; 44] = [
        0x52824683, // movz w3, #0x1234
        0xf2d579a3, // movk x3, #0xabcd, lsl #32
        0x0b410c64, // add w4, w3, w1, lsr #3
        0xcb841c05, // sub x5, x0, x4, asr #7
        0x2b010086, // adds w6, w4, w1
        0xf10043ff, // cmp sp, #16
        0x927cecdf, // and sp, x6, #0xfffffffffffffff0
        0xeb21c89f, // cmp x4, w1, sxtw #2
        0xeac3449f, // ands xzr, x4, x3, ror #17
        0x9a83a085, // csel x5, x4, x3, ge
        0x93c474a6, // extr x6, x5, x4, #29
        0xd37df0c7, // lsl x7, x6, #3
        0x934544c4, // sbfx x4, x6, #5, #13
        0x331928a4, // bfi w4, w5, #7, #11
        0x9b041462, // madd x2, x3, x4, x5
        0x9b241462, // smaddl x2, w3, w4, x5
        0x9aca0d03, // sdiv x3, x8, x10
        0x5ac0118b, // clz w11, w12
        0xd503201f, // nop
        0x39000fe7, // strb w7, [sp, #3]
        0x78eb6947, // ldrsh w7, [x10, x11]
        0xb8abd949, // ldrsw x9, [x10, w11, sxtw #2]
        0xf81e0fe2, // str x2, [sp, #-32]!
        0xf84207ff, // ldr xzr, [sp], #32
        0x781fe928, // sttrh w8, [x9, #-2]
        0x3880492a, // ldtrsb x10, [x9, #4]
        0xa9bf7bfd, // stp x29, x30, [sp, #-16]!
        0x69411123, // ldpsw x3, x4, [x9, #8]
        0x294113e3, // ldp w3, w4, [sp, #8]
        0xa8c17bfd, // ldp x29, x30, [sp], #16
        0x58000184, // ldr x4, literal
        0x98000166, // ldrsw x6, literal
        0x18000167, // ldr w7, literal+4
        0xf8408400, // unpredictable writeback: ldr x0, [x0], #8
        0xa94010a4, // unpredictable pair: ldp x4, x4, [x5]
        0xd503233f, // paciasp
        0x35000085, // cbnz w5, bb_40a0
        0xb6480066, // tbz x6, #41, bb_40a0
        0x5400004a, // b.ge bb_40a0
        0x14000002, // b bb_40a4
        0xaa0603e5, // mov x5, x6
        0xd65f03c0, // ret
        0x87654321, 0x12345678, // literal at 0x40a8
    ];
    let ir = arm64_ir(&words);
    let op = |index: u64| {
        ir.blocks
            .iter()
            .flat_map(|block| &block.operations)
            .find(|op| op.address == BASE + index * 4)
            .unwrap()
    };

    assert_eq!(op(2).text, "x4 = zext.32->64(add.32 w3, lsr(w1, 3))");
    assert_eq!(op(3).text, "x5 = sub.64 x0, asr(x4, 7)");
    assert_eq!(op(4).text, "w6, nzcv = add_flags.32 w4, w1");
    assert_eq!(op(5).text, "nzcv = sub_flags.64 sp, 0x10");
    assert!(matches!(
        op(6).arm64_effect,
        Some(Arm64Effect::Compute {
            destination: Arm64Register::StackPointer,
            ..
        })
    ));
    assert_eq!(op(7).text, "nzcv = sub_flags.64 x4, lsl(sxt32(w1), 2)");
    assert_eq!(op(8).text, "nzcv = and_flags.64 x4, ror(x3, 17)");
    assert_eq!(op(9).text, "x5 = csel.64 x4, x3, nzcv.ge");
    assert_eq!(op(10).text, "x6 = extr.64 x5, x4, 0x1d");
    assert_eq!(op(11).text, "x7 = lsl.64 x6, 0x3");
    assert!(
        matches!(&op(13).arm64_effect, Some(Arm64Effect::Compute { operator: "bfm", operands, .. }) if matches!(operands[0], Arm64Operand::Register { register: Arm64Register::General { index: 4 }, .. }))
    );
    assert_eq!(op(15).text, "x2 = smaddl.64 w3, w4, x5");

    assert_eq!(op(19).text, "store.8 [sp + 0x3], w7");
    assert_eq!(
        op(20).text,
        "x7 = zext.32->64(sext.16->32(load.16 [x10 + x11]))"
    );
    assert_eq!(
        op(21).text,
        "x9 = sext.32->64(load.32 [x10 + lsl(sxt32(w11), 2)])"
    );
    assert_eq!(op(22).text, "store.64 [sp - 0x20], x2; sp = sp - 0x20");
    assert_eq!(op(23).text, "discard(load.64 [sp]); sp = sp + 0x20");
    assert!(matches!(
        op(24).arm64_effect,
        Some(Arm64Effect::Store {
            unprivileged: true,
            ..
        })
    ));
    assert_eq!(
        op(26).text,
        "store_pair.64 [sp - 0x10], x29, x30; sp = sp - 0x10"
    );
    assert_eq!(op(27).text, "x3, x4 = load_pair_signed.32->64 [x9 + 0x8]");
    assert_eq!(op(28).text, "w3, w4 = load_pair.32 [sp + 0x8]");
    assert_eq!(op(29).text, "x29, x30 = load_pair.64 [sp]; sp = sp + 0x10");
    assert!(matches!(
        op(31).arm64_effect,
        Some(Arm64Effect::Load {
            signed: true,
            address: Arm64Address::Literal { address: 0x40a8 },
            ..
        })
    ));
    for index in 33..=35 {
        assert!(op(index).text.starts_with("asm "));
        assert!(op(index).arm64_effect.is_none());
        assert!(
            serde_json::to_value(op(index))
                .unwrap()
                .get("arm64_effect")
                .is_none()
        );
    }

    let terms = |index: u64| {
        ir.blocks
            .iter()
            .map(|block| &block.terminator)
            .find(|terminal| terminal.address == BASE + index * 4)
            .unwrap()
    };
    assert!(matches!(
        terms(36).arm64_condition,
        Some(Arm64Predicate::Zero {
            width: 32,
            nonzero: true,
            ..
        })
    ));
    assert!(matches!(
        terms(37).arm64_condition,
        Some(Arm64Predicate::Bit {
            bit: 41,
            set: false,
            ..
        })
    ));
    assert!(matches!(
        terms(38).arm64_condition,
        Some(Arm64Predicate::Flags { condition: "ge" })
    ));
    assert!(terms(38).display_text().contains("branch nzcv.ge"));
    let json = serde_json::to_value(op(21)).unwrap();
    assert_eq!(json["arm64_effect"]["access_width"], 32);
    assert_eq!(
        json["arm64_effect"]["address"]["index"]["extension"]["signed"],
        true
    );
    assert_eq!(
        json["arm64_effect"]["address"]["index"]["shift"]["amount"],
        2
    );
    let json = serde_json::to_value(op(29)).unwrap();
    assert_eq!(
        json["arm64_effect"]["address"]["base"]["kind"],
        "stack_pointer"
    );
    assert_eq!(json["arm64_effect"]["address"]["offset"], 0);
    assert_eq!(json["arm64_effect"]["address"]["writeback"], 16);
}
