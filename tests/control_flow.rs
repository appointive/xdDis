use xddis::analysis::{
    AnalysisStart, Checkpoint, Control, DecodeIssue, Edge, EdgeKind, FunctionSource, Options,
    Phase, RecoveryMethod, Reference, ReferenceKind, analyze, analyze_controlled,
    analyze_incremental, analyze_with_progress,
};
use xddis::decode::Flow;
use xddis::image::{Image, Mode};

#[test]
fn a_manual_pause_restores_the_same_instructions_before_resuming() {
    let mut bytes = vec![0x90; 1030];
    bytes.push(0xc3);
    let image = Image::raw(&bytes, Mode::X64, 0x1000).unwrap();
    let options = Options::default();
    let (paused, saved) =
        analyze_controlled(&image, &[], options, AnalysisStart::Fresh, |progress| {
            Ok(
                if progress.phase == Phase::Decoding && progress.attempts == 512 {
                    Control::Pause
                } else {
                    Control::Continue
                },
            )
        })
        .unwrap();
    assert!(paused.paused);
    assert!(!paused.instruction_limit_reached);
    assert_eq!(paused.instructions.len(), 512);

    let saved: Checkpoint =
        serde_json::from_slice(&serde_json::to_vec(&saved.unwrap()).unwrap()).unwrap();
    let (restored, saved) = analyze_controlled(
        &image,
        &[],
        options,
        AnalysisStart::Restore(&saved),
        |progress| {
            assert_eq!(progress.attempts, 512);
            Ok(Control::Continue)
        },
    )
    .unwrap();
    assert!(restored.paused);
    assert_eq!(
        serde_json::to_value(restored).unwrap(),
        serde_json::to_value(paused).unwrap()
    );

    let (completed, next) = analyze_controlled(
        &image,
        &[],
        options,
        AnalysisStart::Resume(&saved.unwrap()),
        |progress| {
            assert!(progress.attempts >= 512);
            Ok(Control::Continue)
        },
    )
    .unwrap();
    assert!(next.is_none());
    assert_eq!(
        serde_json::to_value(completed).unwrap(),
        serde_json::to_value(analyze(&image, &[], options).unwrap()).unwrap()
    );
}

#[test]
fn an_incremental_analysis_keeps_undecoded_fallthrough_and_queued_recovery() {
    let bytes = [0xd9, 0xf0, 0x90, 0xc3];
    let image = Image::raw(&bytes, Mode::X64, 0x1000).unwrap();
    let mut checkpoint = None;
    for budget in 1..=3 {
        let options = Options {
            max_instructions: budget,
            ..Options::default()
        };
        let (report, next) =
            analyze_incremental(&image, &[], options, checkpoint.as_ref(), |progress| {
                assert!(progress.attempts >= budget - 1);
                Ok(())
            })
            .unwrap();
        if budget == 3 {
            let complete = analyze(&image, &[], Options::default()).unwrap();
            assert_eq!(
                serde_json::to_value(&report).unwrap(),
                serde_json::to_value(&complete).unwrap()
            );
            assert!(next.is_none());
        } else {
            assert!(report.instruction_limit_reached);
            assert!(next.is_some());
        }
        checkpoint = next;
    }
}

#[test]
fn analysis_reports_progress_and_can_stop_with_decoding_still_pending() {
    let mut bytes = vec![0x90; 2048];
    bytes.push(0xc3);
    let image = Image::raw(&bytes, Mode::X64, 0x1000).unwrap();
    let options = Options::default();
    let mut observations = Vec::new();
    let stopped = analyze_with_progress(&image, &[], options, |progress| {
        observations.push(progress);
        anyhow::ensure!(progress.attempts < 512, "stopped by caller");
        Ok(())
    });
    assert_eq!(stopped.unwrap_err().to_string(), "stopped by caller");
    assert_eq!(observations.last().unwrap().attempts, 512);

    observations.clear();
    let report = analyze_with_progress(&image, &[], options, |progress| {
        observations.push(progress);
        Ok(())
    })
    .unwrap();
    assert_eq!(report.instructions.len(), bytes.len());
    assert!(matches!(
        observations.last().unwrap().phase,
        Phase::Finalizing
    ));
    assert_eq!(observations.last().unwrap().decoded, bytes.len());
}

#[test]
fn recovers_a_diamond_a_callee_and_a_rip_relative_reference() {
    let bytes = [
        0x85, 0xff, // 1000  test edi, edi
        0x74, 0x08, // 1002  je 100c
        0xe8, 0x0b, 0x00, 0x00, 0x00, // 1004  call 1014
        0xeb, 0x08, // 1009  jmp 1013
        0xcc, // 100b  padding
        0x48, 0x8d, 0x05, 0x0d, 0, 0, 0,    // 100c  lea rax, [1020]
        0xc3, // 1013  ret
        0x31, 0xc0, // 1014  xor eax, eax
        0xc3, // 1016  ret
    ];
    let image = Image::raw(&bytes, Mode::X64, 0x1000).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();

    assert_eq!(
        report
            .reachable_blocks(0x1000)
            .into_iter()
            .collect::<Vec<_>>(),
        [0x1000, 0x1004, 0x100c, 0x1013]
    );
    assert_eq!(
        report.blocks[&0x1000].successors,
        [
            Edge {
                target: 0x100c,
                kind: EdgeKind::Taken
            },
            Edge {
                target: 0x1004,
                kind: EdgeKind::NotTaken
            },
        ]
    );
    assert_eq!(report.blocks[&0x1004].instruction_count, 2);
    assert_eq!(report.functions.len(), 2);
    assert!(
        report.functions[&0x1014]
            .sources
            .contains(&FunctionSource::DirectCall)
    );
    assert_eq!(
        report.references_to(0x1014),
        [Reference {
            source: 0x1004,
            kind: ReferenceKind::Call,
            target: 0x1014
        }]
    );
    assert_eq!(
        report.references_to(0x1020),
        [Reference {
            source: 0x100c,
            kind: ReferenceKind::Memory,
            target: 0x1020
        }]
    );
    assert!(!report.instructions.contains_key(&0x100b));
}

#[test]
fn backward_branch_splits_a_previously_decoded_block() {
    let image = Image::raw(&[0x90, 0x90, 0xeb, 0xfd], Mode::X86, 0x2000).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();

    assert_eq!(report.blocks[&0x2000].end, 0x2001);
    assert_eq!(
        report.blocks[&0x2000].successors,
        [Edge {
            target: 0x2001,
            kind: EdgeKind::Fallthrough
        }]
    );
    assert_eq!(
        report.blocks[&0x2001].successors,
        [Edge {
            target: 0x2001,
            kind: EdgeKind::Jump
        }]
    );
}

#[test]
fn overlapping_target_is_reported_without_decoding_it_twice() {
    let image = Image::raw(&[0xb8, 1, 0, 0, 0, 0xeb, 0xfa], Mode::X64, 0x3000).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();

    assert_eq!(report.instructions.len(), 2);
    assert_eq!(report.references_to(0x3001).len(), 1);
    assert!(!report.blocks.contains_key(&0x3001));
    assert!(matches!(
        report.issues[&0x3001],
        DecodeIssue::OverlappingInstruction { existing: 0x3000 }
    ));
}

#[test]
fn instruction_budget_distinguishes_partial_and_completed_work() {
    let options = Options {
        max_instructions: 1,
        ..Options::default()
    };
    let partial = Image::raw(&[0x90, 0xc3], Mode::X86, 0).unwrap();
    let complete = Image::raw(&[0xc3, 0x90], Mode::X86, 0).unwrap();

    let partial_report = analyze(&partial, &[], options).unwrap();
    assert!(partial_report.instruction_limit_reached);
    assert_eq!(partial_report.instructions.len(), 1);
    let complete_report = analyze(&complete, &[], options).unwrap();
    assert!(!complete_report.instruction_limit_reached);
    assert_eq!(complete_report.instructions[&0].flow, Flow::Return);
}

#[test]
fn indirect_jump_preserves_the_pointer_reference_without_inventing_a_target() {
    let image = Image::raw(&[0xff, 0x25, 0x10, 0, 0, 0], Mode::X64, 0).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();

    assert_eq!(report.instructions[&0].flow, Flow::Jump { target: None });
    assert!(report.blocks[&0].successors.is_empty());
    assert_eq!(report.references_to(0x16)[0].kind, ReferenceKind::Memory);
}

#[test]
fn explicit_entry_is_prioritized_and_a_truncated_instruction_is_reported() {
    let image = Image::raw(&[0xc3, 0x0f], Mode::X64, 0x1000).unwrap();
    let report = analyze(&image, &[0x1001], Options::default()).unwrap();

    assert!(matches!(
        report.issues[&0x1001],
        DecodeIssue::InvalidInstruction
    ));
    assert!(
        report.functions[&0x1001]
            .sources
            .contains(&FunctionSource::User)
    );
    assert!(report.instructions.contains_key(&0x1000));
    assert!(analyze(&image, &[0x1002], Options::default()).is_err());
}

#[test]
fn fixed_length_recovery_keeps_unknown_code_out_of_confirmed_control_flow() {
    let aarch64 = [0xd503201f_u32, 0xffff_ffff, 0xffff_ffff, 0xd65f03c0]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect::<Vec<_>>();
    let riscv = [0x13, 0, 0, 0, 0x0b, 0, 0, 0, 0x82, 0x80];
    let riscv_long = [0x13, 0, 0, 0, 0x1f, 0, 0, 0, 0, 0, 0x82, 0x80];
    for (mode, bytes, resume) in [
        (Mode::Arm64, aarch64.as_slice(), 0x100c),
        (Mode::RiscV64, riscv.as_slice(), 0x1008),
        (Mode::RiscV32, riscv_long.as_slice(), 0x100a),
    ] {
        let image = Image::raw(bytes, mode, 0x1000).unwrap();
        let report = analyze(&image, &[], Options::default()).unwrap();
        assert!(
            matches!(report.issues[&0x1004], DecodeIssue::Resynchronized {
            resume_at, method: RecoveryMethod::EncodedLength
        } if resume_at == resume)
        );
        assert_eq!(report.instructions[&resume].flow, Flow::Return);
        assert_eq!(report.blocks[&0x1004].instruction_count, 0);
        assert_eq!(
            report.blocks[&0x1004].successors,
            [Edge {
                target: resume,
                kind: EdgeKind::Recovery
            }]
        );
        assert!(report.listing_blocks(0x1000).contains(&resume));
        assert!(!report.reachable_blocks(0x1000).contains(&resume));
        let ir =
            xddis::decompile::lift_ir(&report, mode, 0x1000, xddis::decompile::Abi::Unknown, None)
                .unwrap();
        assert!(
            ir.blocks
                .iter()
                .any(|block| block.address == resume && block.recovered)
        );
        assert!(
            matches!(ir.blocks[1].terminator.exit, xddis::decompile::IrExit::DecodeGap {
            resume_at, method: RecoveryMethod::EncodedLength
        } if resume_at == resume)
        );
    }
}

#[test]
fn x86_recovery_uses_known_envelopes_or_a_checked_heuristic() {
    for (bytes, resume, method) in [
        (
            &[0x90, 0xd9, 0xf0, 0xc3][..],
            0x1003,
            RecoveryMethod::EncodedLength,
        ), // f2xm1
        (
            &[0x90, 0xd6, 0x90, 0xc3][..],
            0x1002,
            RecoveryMethod::Heuristic,
        ),
        (
            &[0x90, 0xc4, 0xe3, 0x65, 0x4c, 0xd4, 0x50, 0xc3][..],
            0x1007,
            RecoveryMethod::EncodedLength,
        ), // vpblendvb ymm2, ymm3, ymm4, ymm5
    ] {
        let image = Image::raw(bytes, Mode::X64, 0x1000).unwrap();
        let report = analyze(&image, &[], Options::default()).unwrap();
        assert!(
            matches!(report.issues[&0x1001], DecodeIssue::Resynchronized {
            resume_at, method: used
        } if resume_at == resume && used == method)
        );
        assert!(!report.reachable_blocks(0x1000).contains(&resume));
        assert!(report.listing_blocks(0x1000).contains(&resume));
        let code = xddis::decompile::decompile(&report, Mode::X64, 0x1000)
            .unwrap()
            .to_string();
        assert!(code.contains("__decode_gap(0x1001)"), "{code}");
        assert!(code.contains(&format!("loc_{resume:x}:")), "{code}");
        assert!(
            code.contains("Recovered code. Incoming machine state is unknown."),
            "{code}"
        );
    }
}

#[test]
fn recovery_does_not_override_a_discovered_block_or_cross_the_budget() {
    let bytes = [0x74, 3, 0xd6, 0x48, 0xb8, 0xc3, 0];
    let image = Image::raw(&bytes, Mode::X64, 0x1000).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    assert!(matches!(
        report.issues[&0x1002],
        DecodeIssue::Resynchronized {
            resume_at: 0x1005,
            method: RecoveryMethod::KnownBoundary
        }
    ));
    assert_eq!(report.instructions[&0x1005].flow, Flow::Return);
    assert!(!report.instructions.contains_key(&0x1003));

    let bare = Image::raw(&[0xd9, 0xf0, 0xc3], Mode::X64, 0x1000).unwrap();
    let report = analyze(
        &bare,
        &[],
        Options {
            max_instructions: 1,
            ..Options::default()
        },
    )
    .unwrap();
    assert!(report.instruction_limit_reached);
    assert!(report.instructions.is_empty());
}
