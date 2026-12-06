use super::*;
use egui::{Event, FullOutput, PointerButton, Pos2, RawInput, Rect, Shape};
use xddis::image::Image;

#[test]
fn discord_presence_follows_the_open_file_and_active_function() {
    let temp = tempfile::tempdir().unwrap();
    let first = temp.path().join("first.elf");
    let second = temp.path().join("second.elf");
    std::fs::write(&first, workspace_elf(&[0xe8, 1, 0, 0, 0, 0xc3, 0xc3])).unwrap();
    std::fs::write(&second, workspace_elf(&[0xc3])).unwrap();
    let context = Context::default();
    let mut app = App::default();
    assert!(app.discord_presence().binary.is_none());

    app.load(first, &context);
    let pending = app.discord_presence();
    assert_eq!(pending.binary.unwrap().name, "first.elf");
    assert!(pending.function.is_none());
    finish_load(&mut app, &context);
    let active = app.discord_presence();
    let activity = serde_json::to_value(active.activity(123)).unwrap();
    assert_eq!(activity["details"], "first.elf · ELF · x86-64");
    assert_eq!(activity["state"], "0x1000 · entry");
    assert_eq!(activity["status_display_type"], 2);

    app.open_function(0x1000);
    let activity = serde_json::to_value(app.discord_presence().activity(123)).unwrap();
    assert_eq!(activity["details"], "0x1000 · entry");
    assert_eq!(activity["state"], "first.elf · ELF · x86-64");

    app.open_function(0x1006);
    let function = app.discord_presence().function.unwrap();
    assert_eq!(function.address, 0x1006);
    assert_eq!(function.name, "sub_1006");
    app.workspace
        .as_ref()
        .unwrap()
        .annotations
        .write()
        .unwrap()
        .edit(Target::Function(0x1006), Some("dispatch_event".into()));
    let activity = serde_json::to_value(app.discord_presence().activity(123)).unwrap();
    assert_eq!(activity["details"], "0x1006 · dispatch_event");
    assert_eq!(activity["state"], "first.elf · ELF · x86-64");
    assert_eq!(activity["status_display_type"], 2);
    app.close_function_tab(1);
    assert_eq!(app.discord_presence().function.unwrap().address, 0x1000);
    app.close_function_tab(0);
    let active = app.discord_presence();
    assert_eq!(active.binary.unwrap().name, "first.elf");
    assert!(active.function.is_none());

    app.open_function(0x1006);
    app.load(second, &context);
    let pending = app.discord_presence();
    assert_eq!(pending.binary.unwrap().name, "second.elf");
    assert!(pending.function.is_none());
    finish_load(&mut app, &context);
    let active = app.discord_presence();
    assert_eq!(active.binary.unwrap().name, "second.elf");
    assert_eq!(active.function.unwrap().address, 0x1000);
    assert!(!active.focus_function);
}

fn save_paused_recovery(store: &RecoveryStore, binary: &Path) -> SavedRecovery {
    use xddis::analysis::Control;

    let mut code = vec![0x90; 1536];
    code.push(0xc3);
    std::fs::write(binary, workspace_elf(&code)).unwrap();
    let workspace = Workspace::load(
        LoadRequest {
            path: binary.to_path_buf(),
            symbols: None,
            mode: None,
            expected: None,
            instruction_limit: 2048,
            checkpoint: None,
        },
        None,
        |progress| {
            Ok(
                if matches!(progress, LoadProgress::Analyzing(state) if state.attempts == 512) {
                    Control::Pause
                } else {
                    Control::Continue
                },
            )
        },
    )
    .unwrap();
    store.target(None).write(&Session::new(&workspace)).unwrap()
}

#[test]
fn a_moved_binary_can_be_located_before_resuming_its_backup() {
    use std::fs;

    let temp = tempfile::tempdir().unwrap();
    let store = RecoveryStore::new(temp.path().join("xdDis"));
    let original = temp.path().join("original.elf");
    let moved = temp.path().join("relocated.elf");
    let wrong = temp.path().join("different.elf");
    let saved = save_paused_recovery(&store, &original);
    fs::rename(&original, &moved).unwrap();
    fs::write(&wrong, workspace_elf(&[0xc3])).unwrap();
    let context = Context::default();
    let mut app = App {
        recovery_store: Some(store.clone()),
        ..App::default()
    };
    read_recovery(&mut app, &context);
    frame(&mut app, &context, Vec::new());
    let output = frame(&mut app, &context, Vec::new());
    assert!(text_center(&output, "Binary moved or missing", 250.0).is_some());
    assert!(text_center(&output, "Resume Saved Analysis", 250.0).is_none());
    let locate = text_center(&output, "Locate Binary…", 250.0).unwrap();
    click(&mut app, &context, locate);
    let Some(WorkspaceDialog::LocateRecovery(selected)) = app.workspace_dialog.take() else {
        panic!("Expected a file picker for the selected recovery");
    };
    assert_eq!(selected.path(), saved.path());
    app.relink_saved_analysis(&context, selected.clone(), wrong);
    finish_load(&mut app, &context);
    assert!(app.error.as_ref().unwrap().contains("differs"));
    assert_eq!(Session::read(saved.path()).unwrap().binary, original);

    app.relink_saved_analysis(&context, selected, moved.clone());
    finish_load(&mut app, &context);
    assert!(app.workspace.is_none());
    assert!(app.error.is_none(), "{:?}", app.error);
    let session = Session::read(saved.path()).unwrap();
    assert_eq!(session.binary, moved);
    assert_eq!(session.checkpoint.unwrap().attempts(), 512);

    frame(&mut app, &context, Vec::new());
    let output = frame(&mut app, &context, Vec::new());
    assert!(text_center(&output, "relocated.elf", 250.0).is_some());
    let resume = text_center(&output, "Resume Saved Analysis", 250.0).unwrap();
    click(&mut app, &context, resume);
    finish_load(&mut app, &context);
    assert_eq!(app.workspace.as_ref().unwrap().path, moved);
    assert_eq!(
        app.workspace.as_ref().unwrap().report.instructions.len(),
        1537
    );
    assert!(!saved.path().exists());
}

#[test]
fn invalid_recoveries_are_reported_without_restarting_analysis() {
    use std::fs;

    let temp = tempfile::tempdir().unwrap();
    let store = RecoveryStore::new(temp.path().join("xdDis"));
    let binary = temp.path().join("fixture.elf");
    let mut saved = save_paused_recovery(&store, &binary);
    let mut contents = serde_json::to_value(saved.read().unwrap()).unwrap();
    let incompatible = saved.path().with_file_name("incompatible.xddis");
    let mut future = contents.clone();
    future["checkpoint"]["version"] = 999.into();
    fs::write(&incompatible, serde_json::to_vec(&future).unwrap()).unwrap();

    let instruction = contents["checkpoint"]["instructions"]
        .as_object_mut()
        .unwrap()
        .values_mut()
        .next()
        .unwrap();
    instruction["bytes"][0] = 0xcc.into();
    fs::write(saved.path(), serde_json::to_vec(&contents).unwrap()).unwrap();
    let context = Context::default();
    let mut app = App {
        recovery_store: Some(store),
        ..App::default()
    };
    read_recovery(&mut app, &context);
    let incompatible = app
        .recovery_catalog
        .entries
        .iter()
        .find(|entry| entry.saved.path() == incompatible)
        .unwrap();
    assert!(matches!(
        incompatible.issue,
        Some(RecoveryIssue::InvalidBackup(_))
    ));

    frame(&mut app, &context, Vec::new());
    let output = frame(&mut app, &context, Vec::new());
    let resume = text_center(&output, "Resume Saved Analysis", 250.0).unwrap();
    click(&mut app, &context, resume);
    finish_load(&mut app, &context);
    assert!(app.workspace.is_none());
    assert!(saved.path().exists());
    let rejected = app
        .recovery_catalog
        .entries
        .iter()
        .find(|entry| entry.saved.path() == saved.path())
        .unwrap();
    assert!(matches!(
        rejected.issue,
        Some(RecoveryIssue::InvalidBackup(_))
    ));
}

#[test]
fn recovery_filters_combine_and_deleting_requires_confirmation() {
    use std::fs;
    use xddis::analysis::{AnalysisStart, Control, Options, analyze_controlled};

    let temp = tempfile::tempdir().unwrap();
    let store = RecoveryStore::new(temp.path().join("xdDis"));
    let save = |name, mode| {
        let binary = temp.path().join(name);
        let code = [0; 4];
        fs::write(&binary, code).unwrap();
        let image = Image::raw(&code, mode, 0x1000).unwrap();
        let options = Options::default();
        let (_, checkpoint) =
            analyze_controlled(&image, &[], options, AnalysisStart::Fresh, |_| {
                Ok(Control::Pause)
            })
            .unwrap();
        let mut session = Session::for_binary(
            binary,
            *blake3::hash(&code).as_bytes(),
            mode,
            None,
            options.max_instructions,
        );
        session.checkpoint = checkpoint.map(Arc::new);
        store
            .target(None)
            .write(&session)
            .unwrap()
            .path()
            .to_path_buf()
    };
    let x64 = save("target-x64.elf", Mode::X64);
    let arm = save("Target-arm.elf", Mode::Arm64);
    let other = save("other.elf", Mode::Arm64);

    let context = Context::default();
    let mut app = App {
        recovery_store: Some(store.clone()),
        ..App::default()
    };
    read_recovery(&mut app, &context);
    frame(&mut app, &context, Vec::new());
    let output = frame(&mut app, &context, Vec::new());
    let search = text_center(&output, "Search by binary name", 250.0).unwrap();
    click(&mut app, &context, search);
    let output = frame(&mut app, &context, vec![Event::Text("TaRGET".into())]);
    assert!(text_center(&output, "target-x64.elf", 250.0).is_some());
    assert!(text_center(&output, "Target-arm.elf", 250.0).is_some());
    assert!(text_center(&output, "other.elf", 250.0).is_none());
    let filter = text_center(&output, "All architectures", 250.0).unwrap();
    let output = click(&mut app, &context, filter);
    let aarch64 = text_center(&output, "AArch64", 250.0).unwrap();
    let output = click(&mut app, &context, aarch64);
    assert!(text_center(&output, "target-x64.elf", 250.0).is_none());
    assert!(text_center(&output, "Target-arm.elf", 250.0).is_some());
    assert!(text_center(&output, "other.elf", 250.0).is_none());

    let delete = text_center(&output, "Delete Backup…", 250.0).unwrap();
    let output = click(&mut app, &context, delete);
    assert!(text_center(&output, "Delete saved analysis?", 250.0).is_some());
    assert_eq!(app.recovery_deletion.as_ref().unwrap().saved.path(), arm);
    assert!(arm.exists());
    let cancel = text_center(&output, "Cancel", 250.0).unwrap();
    let output = click(&mut app, &context, cancel);
    assert!(app.recovery_deletion.is_none());
    assert!(arm.exists());

    let delete = text_center(&output, "Delete Backup…", 250.0).unwrap();
    let output = click(&mut app, &context, delete);
    let confirm = text_center(&output, "Delete Backup", 250.0).unwrap();
    let output = click(&mut app, &context, confirm);
    assert!(!arm.exists());
    assert!(x64.exists());
    assert!(other.exists());
    assert_eq!(
        fs::read(temp.path().join("Target-arm.elf")).unwrap(),
        [0; 4]
    );
    assert_eq!(store.list().entries.len(), 2);
    assert!(text_center(&output, "No saved analyses match your filters.", 250.0).is_some());
    let clear = text_center(&output, "Clear Filters", 250.0).unwrap();
    let output = click(&mut app, &context, clear);
    assert!(text_center(&output, "target-x64.elf", 250.0).is_some());
    assert!(text_center(&output, "other.elf", 250.0).is_some());
}

#[test]
fn startup_lists_several_recoveries_and_resumes_only_the_selected_analysis() {
    use std::{
        fs,
        time::{Duration, UNIX_EPOCH},
    };
    use xddis::analysis::Control;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("xdDis");
    let store = RecoveryStore::new(root.clone());
    let older_binary = temp.path().join("older.elf");
    let newer_binary = temp.path().join("newer.elf");
    let mut code = vec![0x90; 1536];
    code.push(0xc3);
    let save = |path: &Path, attempts, saved_at| {
        fs::write(path, workspace_elf(&code)).unwrap();
        let workspace = Workspace::load(
            LoadRequest {
                path: path.to_path_buf(),
                symbols: None,
                mode: None,
                expected: None,
                instruction_limit: 2048,
                checkpoint: None,
            },
            None,
            |progress| {
                Ok(if matches!(progress, LoadProgress::Analyzing(state) if state.attempts == attempts) {
                    Control::Pause
                } else {
                    Control::Continue
                })
            },
        )
        .unwrap();
        let saved = store.target(None).write(&Session::new(&workspace)).unwrap();
        fs::File::options()
            .write(true)
            .open(saved.path())
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(saved_at))
            .unwrap();
        saved.path().to_path_buf()
    };
    let older = save(&older_binary, 512, 1_700_000_000);
    let newer = save(&newer_binary, 1024, 1_700_000_060);
    let legacy = root.join("paused-analysis.xddis");
    fs::rename(older, &legacy).unwrap();
    fs::write(newer.with_file_name("damaged.xddis"), b"{").unwrap();

    let context = Context::default();
    let mut app = App {
        recovery_store: Some(store.clone()),
        ..App::default()
    };
    read_recovery(&mut app, &context);
    let entries: Vec<_> = app
        .recovery_catalog
        .entries
        .iter()
        .filter_map(|entry| entry.preview.as_ref())
        .collect();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].binary, newer_binary);
    assert_eq!(entries[0].checkpoint.as_ref().unwrap().instructions, 1024);
    assert_eq!(entries[1].binary, older_binary);
    assert_eq!(entries[1].checkpoint.as_ref().unwrap().instructions, 512);
    assert_eq!(app.recovery_catalog.entries.len(), 3);
    frame(&mut app, &context, Vec::new());
    let output = frame(&mut app, &context, Vec::new());
    let older_title = text_center(&output, "older.elf", 250.0).unwrap();
    let newer_title = text_center(&output, "newer.elf", 250.0).unwrap();
    assert!(newer_title.y < older_title.y);
    assert!(text_center(&output, "x86-64 · Saved 2023-11-14 22:13:20 UTC", 250.0).is_some());
    assert!(text_center(&output, "Invalid backup", 250.0).is_some());
    let button = output
        .shapes
        .iter()
        .find_map(|clipped| {
            let Shape::Text(shape) = &clipped.shape else {
                return None;
            };
            let center = shape.pos + shape.galley.size() / 2.0;
            (shape.galley.text() == "Resume Saved Analysis"
                && center.y > older_title.y
                && clipped.clip_rect.contains(center))
            .then_some(center)
        })
        .unwrap();
    click(&mut app, &context, button);
    finish_load(&mut app, &context);
    assert!(app.error.is_none(), "{:?}", app.error);
    assert_eq!(app.workspace.as_ref().unwrap().path, older_binary);
    assert_eq!(
        app.workspace.as_ref().unwrap().report.instructions.len(),
        code.len()
    );
    assert!(!legacy.exists());
    let catalog = store.list();
    let remaining = catalog
        .entries
        .iter()
        .find(|entry| entry.preview.is_some())
        .unwrap();
    assert_eq!(remaining.saved.path(), newer);
    assert_eq!(
        remaining
            .preview
            .as_ref()
            .unwrap()
            .checkpoint
            .as_ref()
            .unwrap()
            .instructions,
        1024
    );
}

#[test]
fn an_interrupted_analysis_can_resume_from_the_last_periodic_save() {
    let temp = tempfile::tempdir().unwrap();
    let binary = temp.path().join("interrupted.elf");
    let store = RecoveryStore::new(temp.path().join("xdDis"));
    let mut code = vec![0x90; 1536];
    code.push(0xc3);
    std::fs::write(&binary, workspace_elf(&code)).unwrap();
    let limit = 2048;
    let request = LoadRequest {
        path: binary,
        symbols: None,
        mode: None,
        expected: None,
        instruction_limit: limit,
        checkpoint: None,
    };
    let recovery = crate::recovery::Recovery {
        target: store.target(None),
        session: None,
        status: Default::default(),
    };
    let interrupted = Workspace::load(request, Some(recovery), |progress| {
        if matches!(progress, LoadProgress::Analyzing(state) if state.attempts >= 1024) {
            anyhow::bail!("Simulated interruption");
        }
        Ok(xddis::analysis::Control::Continue)
    });
    assert!(
        matches!(interrupted, Err(error) if format!("{error:#}").contains("Simulated interruption"))
    );

    let saved = store.list().entries[0].saved.path().to_path_buf();
    let context = Context::default();
    let mut saved_view = App::default();
    saved_view.load(saved.clone(), &context);
    finish_load(&mut saved_view, &context);
    let workspace = saved_view.workspace.as_ref().unwrap();
    assert!(workspace.report.paused);
    assert_eq!(workspace.report.instructions.len(), 512);

    let context = Context::default();
    let mut relaunched = App {
        recovery_store: Some(store),
        ..App::default()
    };
    read_recovery(&mut relaunched, &context);
    let output = frame(&mut relaunched, &context, Vec::new());
    assert!(text_center(&output, "interrupted.elf", 250.0).is_some());
    assert!(
        text_center(
            &output,
            "512 instructions decoded · 512 / 2048 decode attempts",
            250.0,
        )
        .is_some()
    );
    let resume = text_center(&output, "Resume Saved Analysis", 250.0).unwrap();
    click(&mut relaunched, &context, resume);
    finish_load(&mut relaunched, &context);
    assert!(relaunched.error.is_none(), "{:?}", relaunched.error);
    let workspace = relaunched.workspace.as_ref().unwrap();
    assert!(!workspace.report.is_partial());
    assert_eq!(workspace.instruction_limit, limit);
    assert_eq!(workspace.report.instructions.len(), code.len());
    assert_eq!(relaunched.location.unwrap().function, 0x1000);
    assert!(!saved.exists());
}

#[test]
fn closing_while_decoding_saves_the_current_queue_before_the_window_exits() {
    let temp = tempfile::tempdir().unwrap();
    let binary = temp.path().join("closing.elf");
    let store = RecoveryStore::new(temp.path().join("xdDis"));
    let mut code = vec![0x90; 3072];
    code.push(0xc3);
    std::fs::write(&binary, workspace_elf(&code)).unwrap();
    let limit = 2048;
    let request = || LoadRequest {
        path: binary.clone(),
        symbols: None,
        mode: None,
        expected: None,
        instruction_limit: limit,
        checkpoint: None,
    };
    let initial = Workspace::load(request(), None, |progress| {
        use xddis::analysis::Control;
        Ok(
            if matches!(progress, LoadProgress::Analyzing(state) if state.attempts == 1024) {
                Control::Pause
            } else {
                Control::Continue
            },
        )
    })
    .unwrap();
    let context = Context::default();
    let task = Load::start(
        LoadRequest {
            checkpoint: initial.checkpoint.clone().map(LoadCheckpoint::Resume),
            ..request()
        },
        Some(store.target(None)),
        None,
        &context,
    )
    .unwrap();
    let mut app = App {
        recovery_store: Some(store.clone()),
        loading: Some(PendingLoad {
            task,
            resume: None,
            session: None,
            reanalyze: false,
        }),
        ..App::default()
    };
    let mut input = RawInput::default();
    input
        .viewports
        .get_mut(&egui::ViewportId::ROOT)
        .unwrap()
        .events
        .push(egui::ViewportEvent::Close);
    let output = context.run(input, |context| {
        app.render(context);
    });
    assert!(
        output.viewport_output[&egui::ViewportId::ROOT]
            .commands
            .contains(&egui::ViewportCommand::CancelClose)
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let output = frame(&mut app, &context, Vec::new());
        if output.viewport_output[&egui::ViewportId::ROOT]
            .commands
            .contains(&egui::ViewportCommand::Close)
        {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "close save timed out");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let saved = store.list().entries[0].saved.path().to_path_buf();
    let checkpoint = Session::read(&saved).unwrap().checkpoint.unwrap();
    let workspace = app.workspace.as_ref().unwrap();
    assert!(checkpoint.attempts() >= 1024);
    assert_eq!(
        checkpoint.attempts(),
        workspace.checkpoint.as_ref().unwrap().attempts()
    );
    assert_eq!(
        checkpoint.instruction_count(),
        workspace.report.instructions.len()
    );

    let context = Context::default();
    let mut relaunched = App {
        recovery_store: Some(store),
        ..App::default()
    };
    read_recovery(&mut relaunched, &context);
    frame(&mut relaunched, &context, Vec::new());
    let output = frame(&mut relaunched, &context, Vec::new());
    let resume = text_center(&output, "Resume with Higher Limit", 250.0).unwrap();
    click(&mut relaunched, &context, resume);
    finish_load(&mut relaunched, &context);
    assert!(relaunched.error.is_none(), "{:?}", relaunched.error);
    let workspace = relaunched.workspace.as_ref().unwrap();
    assert_eq!(workspace.instruction_limit, limit * 2);
    assert_eq!(workspace.report.instructions.len(), code.len());
    assert!(!saved.exists());
}

#[test]
fn a_paused_workspace_can_be_saved_reopened_and_resumed_with_the_same_limit() {
    let temp = tempfile::tempdir().unwrap();
    let binary = temp.path().join("paused.elf");
    let saved = temp.path().join("paused.xddis");
    let store = RecoveryStore::new(temp.path().join("xdDis"));
    let mut bytes = vec![0x90; 16_384];
    bytes.push(0xc3);
    std::fs::write(&binary, workspace_elf(&bytes)).unwrap();
    let context = Context::default();
    let mut original = App {
        recovery_store: Some(store.clone()),
        ..App::default()
    };
    original.load(binary, &context);
    original.loading.as_ref().unwrap().task.pause();
    finish_load(&mut original, &context);
    let workspace = original.workspace.as_ref().unwrap();
    assert!(workspace.report.paused);
    let decoded = workspace.report.instructions.len();
    let limit = workspace.instruction_limit;
    assert!(original.error.is_none(), "{:?}", original.error);
    let auto_saved = store.list().entries[0].saved.path().to_path_buf();
    assert!(Session::read(&auto_saved).unwrap().checkpoint.is_some());
    original.save_session(&saved, &context);
    assert!(original.error.is_none(), "{:?}", original.error);
    drop(original);

    let context = Context::default();
    let mut reopened = App::default();
    reopened.load(saved, &context);
    finish_load(&mut reopened, &context);
    let workspace = reopened.workspace.as_ref().unwrap();
    assert!(workspace.report.paused);
    assert_eq!(workspace.report.instructions.len(), decoded);
    assert_eq!(workspace.instruction_limit, limit);

    let output = frame(&mut reopened, &context, Vec::new());
    let resume = text_center(&output, "Resume Analysis", 300.0).unwrap();
    click(&mut reopened, &context, resume);
    finish_load(&mut reopened, &context);
    let workspace = reopened.workspace.as_ref().unwrap();
    assert!(!workspace.report.is_partial());
    assert_eq!(workspace.report.instructions.len(), bytes.len());
    assert_eq!(workspace.instruction_limit, limit);
    assert!(auto_saved.exists());

    let context = Context::default();
    let mut relaunched = App {
        recovery_store: Some(store),
        ..App::default()
    };
    read_recovery(&mut relaunched, &context);
    frame(&mut relaunched, &context, Vec::new());
    let output = frame(&mut relaunched, &context, Vec::new());
    let resume = text_center(&output, "Resume Saved Analysis", 250.0).unwrap();
    click(&mut relaunched, &context, resume);
    finish_load(&mut relaunched, &context);
    assert!(relaunched.error.is_none(), "{:?}", relaunched.error);
    let resumed = relaunched.workspace.as_ref().unwrap();
    assert!(!resumed.report.is_partial());
    assert_eq!(resumed.report.instructions.len(), bytes.len());
    assert_eq!(resumed.instruction_limit, limit);
    assert!(!auto_saved.exists());
}

#[test]
fn increasing_the_analysis_budget_keeps_the_workspace_and_can_be_cancelled() {
    let temp = tempfile::tempdir().unwrap();
    let binary = temp.path().join("limited.elf");
    let saved = temp.path().join("limited.xddis");
    std::fs::write(&binary, workspace_elf(&[0xe8, 1, 0, 0, 0, 0xc3, 0xc3])).unwrap();
    let context = Context::default();
    let task = Load::start(
        LoadRequest {
            path: binary,
            symbols: None,
            mode: None,
            expected: None,
            instruction_limit: 2,
            checkpoint: None,
        },
        None,
        None,
        &context,
    )
    .unwrap();
    let mut app = App {
        loading: Some(PendingLoad {
            task,
            resume: None,
            session: None,
            reanalyze: false,
        }),
        ..App::default()
    };
    finish_load(&mut app, &context);
    assert!(app.error.is_none(), "{:?}", app.error);
    let limited = Arc::clone(app.workspace.as_ref().unwrap());
    assert!(limited.report.instruction_limit_reached);
    app.toggle_tab_pin(0);
    app.open_function(0x1006);
    app.select_pane(Pane::Ir);
    limited
        .annotations
        .write()
        .unwrap()
        .edit(Target::Function(0x1000), Some("entry_renamed".into()));

    app.resume_analysis(4, &context);
    app.loading.as_ref().unwrap().task.cancel();
    finish_load(&mut app, &context);
    assert!(Arc::ptr_eq(app.workspace.as_ref().unwrap(), &limited));
    assert!(app.error.is_none());

    app.save_session(&saved, &context);
    assert!(Session::read(&saved).unwrap().checkpoint.is_some());
    let context = Context::default();
    let mut app = App::default();
    app.load(saved.clone(), &context);
    finish_load(&mut app, &context);
    let reopened = app.workspace.as_ref().unwrap();
    assert!(reopened.checkpoint.is_some());
    assert!(
        reopened
            .warnings
            .iter()
            .all(|warning| !warning.contains("checkpoint"))
    );

    let output = frame(&mut app, &context, Vec::new());
    let increase = text_center(&output, "Increase Limit", 300.0).unwrap();
    click(&mut app, &context, increase);
    finish_load(&mut app, &context);
    assert!(app.error.is_none(), "{:?}", app.error);
    let expanded = app.workspace.as_ref().unwrap();
    assert_eq!(expanded.instruction_limit, 4);
    assert!(!expanded.report.instruction_limit_reached);
    assert!(expanded.report.instructions.contains_key(&0x1006));
    assert_eq!(
        expanded.function_name(0x1000).as_deref(),
        Some("entry_renamed")
    );
    assert!(app.function_tabs[0].pinned);
    assert_eq!(app.location.unwrap().function, 0x1006);
    assert!(matches!(app.pane, Pane::Ir));
    app.save_session(&saved, &context);

    let context = Context::default();
    let mut reopened = App::default();
    reopened.load(saved, &context);
    finish_load(&mut reopened, &context);
    let workspace = reopened.workspace.as_ref().unwrap();
    assert_eq!(workspace.instruction_limit, 4);
    assert!(!workspace.report.instruction_limit_reached);
}

#[test]
fn dragging_tabs_respects_the_pin_boundary_and_restores_both_orders() {
    let temp = tempfile::tempdir().unwrap();
    let binary = temp.path().join("tab-order.elf");
    let saved = temp.path().join("tab-order.xddis");
    std::fs::write(
        &binary,
        workspace_elf(&[
            0xe8, 11, 0, 0, 0, 0xe8, 8, 0, 0, 0, 0xe8, 5, 0, 0, 0, 0xc3, 0x90, 0xc3, 0x90, 0xc3,
            0x90, 0xc3,
        ]),
    )
    .unwrap();
    let context = Context::default();
    let mut app = App::default();
    app.load(binary, &context);
    finish_load(&mut app, &context);
    for entry in [0x1010, 0x1012, 0x1014] {
        app.open_function(entry);
    }
    app.toggle_tab_pin(0);
    app.toggle_tab_pin(1);
    let order = |app: &App| {
        app.function_tabs
            .iter()
            .map(|tab| tab.location.function)
            .collect::<Vec<_>>()
    };
    frame(&mut app, &context, Vec::new());
    let output = frame(&mut app, &context, Vec::new());

    let regular = text_center(&output, "sub_1012", 300.0).unwrap();
    let last = function_tab_card(&output, "sub_1014");
    let output = drag_tab(
        &mut app,
        &context,
        regular,
        last.right_center() - vec2(5.0, 0.0),
    );
    assert_eq!(order(&app), [0x1000, 0x1010, 0x1014, 0x1012]);

    let pinned = text_center(&output, "sub_1010", 300.0).unwrap();
    let first = function_tab_card(&output, "entry");
    let output = drag_tab(
        &mut app,
        &context,
        pinned,
        first.left_center() + vec2(5.0, 0.0),
    );
    assert_eq!(order(&app), [0x1010, 0x1000, 0x1014, 0x1012]);

    let regular = text_center(&output, "sub_1012", 300.0).unwrap();
    let pinned = text_center(&output, "sub_1010", 300.0).unwrap();
    drag_tab(&mut app, &context, regular, pinned);
    assert_eq!(order(&app), [0x1010, 0x1000, 0x1014, 0x1012]);
    assert_eq!(app.location.unwrap().function, 0x1014);
    app.save_session(&saved, &context);

    let context = Context::default();
    let mut reopened = App::default();
    reopened.load(saved, &context);
    finish_load(&mut reopened, &context);
    assert!(reopened.error.is_none(), "{:?}", reopened.error);
    assert_eq!(order(&reopened), order(&app));
    assert_eq!(
        reopened
            .function_tabs
            .iter()
            .map(|tab| tab.pinned)
            .collect::<Vec<_>>(),
        [true, true, false, false],
    );
    assert_eq!(reopened.location, app.location);
}

fn function_tab_card(output: &FullOutput, name: &str) -> Rect {
    let label = text_center(output, name, 300.0).unwrap();
    output
        .shapes
        .iter()
        .find_map(|clipped| match &clipped.shape {
            Shape::Rect(shape)
                if [SURFACE, SELECTED, HOVER].contains(&shape.fill)
                    && shape.rect.contains(label) =>
            {
                Some(shape.rect)
            }
            _ => None,
        })
        .expect("function tab card")
}

fn drag_tab(app: &mut App, context: &Context, from: Pos2, to: Pos2) -> FullOutput {
    let pointer = |pos, pressed| Event::PointerButton {
        pos,
        button: PointerButton::Primary,
        pressed,
        modifiers: Modifiers::NONE,
    };
    frame(app, context, vec![Event::PointerMoved(from)]);
    frame(app, context, vec![pointer(from, true)]);
    frame(app, context, vec![Event::PointerMoved(from.lerp(to, 0.5))]);
    frame(app, context, vec![Event::PointerMoved(to)]);
    frame(app, context, vec![pointer(to, false)]);
    frame(app, context, Vec::new())
}

#[test]
fn closing_an_inactive_function_tab_uses_its_own_trailing_hit_area() {
    let image = Image::raw(&[0xe8, 1, 0, 0, 0, 0xc3, 0xc3], Mode::X64, 0x1000).unwrap();
    let mut app = App {
        workspace: Some(
            Workspace::from_image("tabs.bin".into(), image)
                .unwrap()
                .into(),
        ),
        ..App::default()
    };
    app.explorer.reset(app.workspace.as_ref().unwrap());
    app.open_function(0x1000);
    app.open_function(0x1006);
    let context = Context::default();
    frame(&mut app, &context, Vec::new());
    let output = frame(&mut app, &context, Vec::new());
    let card = function_tab_card(&output, "entry");
    let close = pos2(card.right() - 14.5, card.center().y);
    click(&mut app, &context, close);
    assert_eq!(app.function_tabs.len(), 1);
    assert_eq!(app.function_tabs[0].location.function, 0x1006);
    assert_eq!(app.location.unwrap().function, 0x1006);
}

#[test]
fn pinned_tabs_stay_on_the_left_and_survive_bulk_close_and_workspace_restore() {
    let temp = tempfile::tempdir().unwrap();
    let binary = temp.path().join("pins.elf");
    let saved = temp.path().join("pins.xddis");
    let bytes = [
        0xe8, 7, 0, 0, 0, 0xe8, 4, 0, 0, 0, 0xc3, 0xcc, 0x90, 0xc3, 0x31, 0xc0, 0xc3,
    ];
    std::fs::write(&binary, workspace_elf(&bytes)).unwrap();
    let context = Context::default();
    let mut app = App::default();
    app.load(binary, &context);
    finish_load(&mut app, &context);
    app.open_function(0x100c);
    app.select_pane(Pane::Ir);
    app.open_function(0x100e);
    let first = frame(&mut app, &context, Vec::new());
    let pinned = text_center(&first, "sub_100c", 300.0).unwrap();
    let menu = mouse_click(&mut app, &context, pinned, PointerButton::Secondary);
    let pin = text_center(&menu, "Pin Tab", 300.0).unwrap();
    let output = click(&mut app, &context, pin);
    assert!(app.function_tabs[0].pinned);
    let pinned = text_center(&output, "sub_100c", 300.0).unwrap();
    let regular = text_center(&output, "entry", 300.0).unwrap();
    assert!(pinned.x < regular.x);
    assert_eq!(app.location.unwrap().function, 0x100e);
    app.save_session(&saved, &context);

    let context = Context::default();
    let mut reopened = App::default();
    reopened.load(saved, &context);
    finish_load(&mut reopened, &context);
    assert!(reopened.error.is_none(), "{:?}", reopened.error);
    assert_eq!(reopened.function_tabs.len(), 3);
    assert!(reopened.function_tabs[0].pinned);
    assert_eq!(reopened.function_tabs[0].location.function, 0x100c);
    assert_eq!(reopened.location.unwrap().function, 0x100e);
    let output = frame(&mut reopened, &context, Vec::new());
    let regular = text_center(&output, "entry", 300.0).unwrap();
    let output = mouse_click(&mut reopened, &context, regular, PointerButton::Secondary);
    let close = text_center(&output, "Close Unpinned Tabs", 300.0).unwrap();
    click(&mut reopened, &context, close);
    assert_eq!(reopened.function_tabs.len(), 1);
    assert_eq!(reopened.location.unwrap().function, 0x100c);
    assert!(matches!(reopened.pane, Pane::Ir));
    reopened.toggle_tab_pin(0);
    reopened.close_unpinned_tabs();
    assert!(reopened.function_tabs.is_empty());
    assert!(reopened.location.is_none());
}

#[test]
fn named_favorites_and_graph_viewport_survive_reopening_the_workspace() {
    let temp = tempfile::tempdir().unwrap();
    let binary = temp.path().join("favorites.elf");
    let saved = temp.path().join("favorites.xddis");
    std::fs::write(
        &binary,
        workspace_elf(&[
            0x85, 0xff, 0x74, 0x08, 0xe8, 0x0b, 0, 0, 0, 0xeb, 0x08, 0xcc, 0x48, 0x8d, 0x05, 0x0d,
            0, 0, 0, 0xc3, 0x31, 0xc0, 0xc3,
        ]),
    )
    .unwrap();
    let root = 0x1000;
    let block = 0x100c;
    let callee = 0x1014;
    let bookmarked = GraphViewport {
        zoom: 0.85,
        offset: [-36.0, -84.0],
    };
    let recent = GraphViewport {
        zoom: 1.04,
        offset: [25.0, -52.0],
    };
    let context = Context::default();
    let mut app = App::default();
    app.load(binary, &context);
    finish_load(&mut app, &context);
    app.select_pane(Pane::Graph);
    app.graph_views.insert(root, bookmarked);
    let output = frame(&mut app, &context, Vec::new());
    let output = wait_for_text(&mut app, &context, output, "0x100c", 300.0);
    let node = text_center(&output, "0x100c", 300.0).unwrap();
    let output = mouse_click(&mut app, &context, node, PointerButton::Secondary);
    let add = text_center(&output, "Add Block Favorite…", 300.0).unwrap();
    let output = click(&mut app, &context, add);
    assert!(text_center(&output, "Add Favorite", 300.0).is_some());
    let select_all = Event::Key {
        key: Key::A,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: Modifiers::COMMAND,
    };
    let output = frame(
        &mut app,
        &context,
        vec![select_all, Event::Text("Dispatch branch".into())],
    );
    let save = text_center(&output, "Save", 300.0).unwrap();
    click(&mut app, &context, save);
    assert_eq!(app.favorites[0].name, "Dispatch branch");
    assert!(matches!(app.favorites[0].target, favorites::Target::Block {
        function, address, viewport
    } if function == root && address == block && viewport == bookmarked));
    app.favorites.push(Favorite {
        name: "Return helper".into(),
        target: favorites::Target::Function { entry: callee },
    });
    app.graph_views.insert(root, recent);
    app.save_session(&saved, &context);
    assert!(app.error.is_none(), "{:?}", app.error);

    let context = Context::default();
    let mut reopened = App::default();
    reopened.load(saved, &context);
    finish_load(&mut reopened, &context);
    assert!(reopened.error.is_none(), "{:?}", reopened.error);
    assert_eq!(reopened.favorites.len(), 2);
    assert!(matches!(reopened.sidebar, Sidebar::Favorites));
    let output = frame(&mut reopened, &context, Vec::new());
    let output = wait_for_text(&mut reopened, &context, output, "Taken Branch", 300.0);
    assert_eq!(reopened.graph_views[&root], recent);
    let bookmark = text_center_between(&output, "Dispatch branch", 40.0, 290.0).unwrap();
    let output = click(&mut reopened, &context, bookmark);
    assert_eq!(
        reopened.location,
        Some(Location {
            function: root,
            address: block
        })
    );
    assert!(matches!(reopened.pane, Pane::Graph));
    assert_eq!(reopened.graph_views[&root], bookmarked);
    let favorite = text_center_between(&output, "Return helper", 40.0, 290.0).unwrap();
    click(&mut reopened, &context, favorite);
    assert_eq!(
        reopened.location,
        Some(Location {
            function: callee,
            address: callee
        })
    );
}

#[test]
fn annotations_restore_names_and_address_comments_and_keep_the_original_analysis() {
    use super::super::annotations::{BindingKey, BindingKind, projected_c};

    let temp = tempfile::tempdir().unwrap();
    let binary = temp.path().join("annotated.elf");
    let saved = temp.path().join("annotated.xddis");
    let bytes = [
        0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10, 0x89, 0x7d, 0xfc, 0x8b, 0x45, 0xfc, 0x83,
        0xc0, 0x05, 0xc9, 0xc3,
    ];
    std::fs::write(&binary, workspace_elf(&bytes)).unwrap();
    let context = Context::default();
    let mut app = App::default();
    app.load(binary, &context);
    finish_load(&mut app, &context);
    let workspace = app.workspace.as_ref().unwrap();
    let decompile = |workspace: &Workspace| {
        decompile_with_debug(
            &workspace.report,
            workspace.mode,
            0x1000,
            Abi::for_image(workspace.format, workspace.mode),
            workspace.debug_symbols.as_ref(),
        )
        .unwrap()
    };
    let code = decompile(workspace);
    let argument = BindingKey::new(BindingKind::Argument, &code.parameters[0]);
    let local = BindingKey::new(BindingKind::Local, &code.locals[0]);
    {
        let mut state = workspace.annotations.write().unwrap();
        state.edit(Target::Function(0x1000), Some("calculate_total".into()));
        state.edit(
            Target::Binding(0x1000, argument.clone()),
            Some("subtotal".into()),
        );
        state.edit(
            Target::Binding(0x1000, local.clone()),
            Some("saved_subtotal".into()),
        );
        state.edit(
            Target::Comment(0x1008),
            Some("Save incoming subtotal".into()),
        );
        state.edit(Target::Function(0x1000), Some("discard_this".into()));
        assert!(state.undo());
    }

    app.select_pane(Pane::Pseudocode);
    app.save_session(&saved, &context);
    assert!(app.error.is_none(), "{:?}", app.error);
    let context = Context::default();
    let mut reopened = App::default();
    reopened.load(saved, &context);
    finish_load(&mut reopened, &context);
    assert!(reopened.error.is_none(), "{:?}", reopened.error);
    let workspace = reopened.workspace.as_ref().unwrap();
    assert_eq!(workspace.report.functions[&0x1000].name, "entry");
    assert_eq!(
        workspace.function_name(0x1000).as_deref(),
        Some("calculate_total")
    );
    assert_eq!(
        workspace.matching_functions("calculate_total", 10),
        [0x1000]
    );
    let original = decompile(workspace);
    assert_eq!(original.parameters[0].name, argument.name);
    assert_eq!(original.locals[0].name, local.name);
    let projection = projected_c(
        &original,
        workspace,
        0x1000,
        &workspace.annotations.read().unwrap().data,
    );
    assert!(
        projection[0].contains("calculate_total(uint32_t subtotal)"),
        "{projection:?}"
    );
    let declaration = "    uint32_t saved_subtotal;";
    assert!(
        projection.iter().any(|line| line == declaration),
        "{projection:?}"
    );
    assert!(
        projection
            .iter()
            .any(|line| line.contains("saved_subtotal = subtotal;  // Save incoming subtotal")),
        "{projection:?}"
    );
    let output = frame(&mut reopened, &context, Vec::new());
    let output = wait_for_text(&mut reopened, &context, output, declaration, 300.0);
    let rename = text_center(&output, "Rename Variable…", 300.0).unwrap();
    let output = click(&mut reopened, &context, rename);
    assert!(text_center(&output, "Rename Argument or Local", 300.0).is_some());
    reopened.annotation_editor = None;
    reopened.select_pane(Pane::Assembly);
    let output = frame(&mut reopened, &context, Vec::new());
    assert!(
        output
            .shapes
            .iter()
            .any(|clipped| matches!(&clipped.shape, Shape::Text(text)
        if text.galley.text().contains("Save incoming subtotal")))
    );
}

#[test]
fn workspace_reopens_tabs_and_panels_in_a_fresh_app_and_relinks_moved_binary() {
    let temp = tempfile::tempdir().unwrap();
    let binary = temp.path().join("fixture.elf");
    let moved = temp.path().join("relocated.elf");
    let saved = temp.path().join("fixture.xddis");
    let fixture = workspace_elf(&[0xe8, 1, 0, 0, 0, 0xc3, 0xc3]);
    std::fs::write(&binary, &fixture).unwrap();
    let context = Context::default();
    let mut app = App::default();
    app.load(binary.clone(), &context);
    finish_load(&mut app, &context);
    assert!(app.error.is_none(), "{:?}", app.error);
    app.set_location(Location {
        function: 0x1000,
        address: 0x1005,
    });
    app.select_pane(Pane::Ir);
    app.open_function(0x1006);
    app.select_pane(Pane::Split);
    app.sidebar = Sidebar::Search;
    session::restore_width(&context, Id::new(session::SEARCH_PANEL), Some(335.0));
    session::restore_width(
        &context,
        EditorPanels::new(app.workspace_revision, 0x1006).split,
        Some(325.0),
    );
    app.save_session(&saved, &context);
    app.save_session(&saved, &context);
    assert!(app.error.is_none(), "{:?}", app.error);
    let mut legacy: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&saved).unwrap()).unwrap();
    for field in [
        "annotations",
        "favorites",
        "favorites_width",
        "graph_views",
        "instruction_limit",
    ] {
        legacy.as_object_mut().unwrap().remove(field);
    }
    for tab in legacy["tabs"].as_array_mut().unwrap() {
        tab.as_object_mut().unwrap().remove("pinned");
    }
    std::fs::write(&saved, serde_json::to_vec(&legacy).unwrap()).unwrap();

    std::fs::rename(&binary, &moved).unwrap();
    let context = Context::default();
    let mut reopened = App::default();
    reopened.load(saved.clone(), &context);
    assert!(matches!(
        reopened.workspace_dialog,
        Some(WorkspaceDialog::Locate)
    ));
    let session = reopened.locate_session.take().unwrap();
    reopened.workspace_dialog = None;
    reopened.restore_session(moved.clone(), session, &context);
    finish_load(&mut reopened, &context);
    assert!(reopened.error.is_none(), "{:?}", reopened.error);
    assert_eq!(reopened.workspace.as_ref().unwrap().path, moved);
    assert_eq!(reopened.function_tabs.len(), 2);
    assert_eq!(reopened.function_tabs[0].location.function, 0x1000);
    assert_eq!(
        reopened.location,
        Some(Location {
            function: 0x1006,
            address: 0x1006
        })
    );
    assert!(matches!(reopened.pane, Pane::Split));
    assert!(matches!(reopened.sidebar, Sidebar::Search));
    let split = EditorPanels::new(reopened.workspace_revision, 0x1006).split;
    frame(&mut reopened, &context, Vec::new());
    assert_eq!(
        session::panel_width(&context, Id::new(session::SEARCH_PANEL)),
        Some(335.0)
    );
    assert_eq!(session::panel_width(&context, split), Some(325.0));
    reopened.open_function(0x1000);
    assert!(matches!(reopened.pane, Pane::Ir));
    assert_eq!(reopened.location.unwrap().address, 0x1005);

    // A changed file at the original path must leave the current workspace open.
    let mut changed = fixture;
    changed[0x45] = 0xcc;
    std::fs::write(&binary, changed).unwrap();
    reopened.load(saved, &context);
    finish_load(&mut reopened, &context);
    assert!(reopened.error.as_ref().unwrap().contains("differs"));
    assert!(reopened.locate_session.is_some());
    assert_eq!(reopened.workspace.as_ref().unwrap().path, moved);
    assert_eq!(reopened.location.unwrap().address, 0x1005);
}

fn finish_load(app: &mut App, context: &Context) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while app.loading.is_some() || app.recovery_open.is_some() || app.recovery_relink.is_some() {
        app.poll_recovery(context);
        app.poll_load(context);
        assert!(std::time::Instant::now() < deadline, "analysis timed out");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

fn read_recovery(app: &mut App, context: &Context) {
    app.list_saved_analyses(context);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while app.recovery_read.is_some() {
        app.poll_recovery(context);
        assert!(
            std::time::Instant::now() < deadline,
            "reading recovery timed out"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(!app.recovery_catalog.entries.is_empty(), "{:?}", app.error);
}

fn workspace_elf(code: &[u8]) -> Vec<u8> {
    use object::elf::*;
    // A linked ELF64 with one executable section and a section name table.
    let names = b"\0.text\0.shstrtab\0";
    let names_start = 0x40 + code.len();
    let section_table = (names_start + names.len()).next_multiple_of(8);
    let mut bytes = vec![0; section_table + 3 * 64];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
    bytes[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
    bytes[40..48].copy_from_slice(&(section_table as u64).to_le_bytes());
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
    bytes[60..62].copy_from_slice(&3u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&2u16.to_le_bytes());
    bytes[0x40..0x40 + code.len()].copy_from_slice(code);
    bytes[names_start..names_start + names.len()].copy_from_slice(names);
    let text = &mut bytes[section_table + 64..section_table + 128];
    text[0..4].copy_from_slice(&1u32.to_le_bytes());
    text[4..8].copy_from_slice(&SHT_PROGBITS.to_le_bytes());
    text[8..16].copy_from_slice(&u64::from(SHF_ALLOC | SHF_EXECINSTR).to_le_bytes());
    text[16..24].copy_from_slice(&0x1000u64.to_le_bytes());
    text[24..32].copy_from_slice(&0x40u64.to_le_bytes());
    text[32..40].copy_from_slice(&(code.len() as u64).to_le_bytes());
    let strings = &mut bytes[section_table + 128..];
    strings[0..4].copy_from_slice(&7u32.to_le_bytes());
    strings[4..8].copy_from_slice(&SHT_STRTAB.to_le_bytes());
    strings[24..32].copy_from_slice(&(names_start as u64).to_le_bytes());
    strings[32..40].copy_from_slice(&(names.len() as u64).to_le_bytes());
    bytes
}

#[test]
fn function_tabs_restore_selection_pane_and_scroll_and_can_be_closed() {
    let first = 0x1000;
    let second = 0x1060;
    let deep = 0x1048;
    let mut bytes = vec![0xe8, 0x5b, 0, 0, 0];
    bytes.resize(0x5f, 0x90);
    bytes.extend([0xc3, 0xc3]);
    let image = Image::raw(&bytes, Mode::X64, first).unwrap();
    let mut app = App {
        workspace: Some(
            Workspace::from_image("tabs.bin".into(), image)
                .unwrap()
                .into(),
        ),
        ..App::default()
    };
    app.explorer.reset(app.workspace.as_ref().unwrap());
    app.set_location(Location {
        function: first,
        address: deep,
    });
    let context = Context::default();
    frame(&mut app, &context, Vec::new());
    let listing = frame(&mut app, &context, Vec::new());
    let deep_row = format!("{deep:016x}");
    let before = text_center(&listing, &deep_row, 300.0).expect("scrolled disassembly");
    // Keep an earlier selected instruction to distinguish saved scroll from a new reveal.
    app.location.as_mut().unwrap().address = first + 5;

    app.open_function(second);
    app.select_pane(Pane::Ir);
    let output = frame(&mut app, &context, Vec::new());
    let first_tab = text_center(&output, "entry", 300.0).expect("first function tab");
    let output = click(&mut app, &context, first_tab);
    assert!(matches!(app.pane, Pane::Assembly));
    assert_eq!(
        app.location,
        Some(Location {
            function: first,
            address: first + 5
        })
    );
    let after = text_center(&output, &deep_row, 300.0).expect("restored disassembly scroll");
    assert!((before.y - after.y).abs() < 1.0);

    let key = |key, modifiers| Event::Key {
        key,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers,
    };
    frame(&mut app, &context, vec![key(Key::Tab, Modifiers::CTRL)]);
    assert!(matches!(app.pane, Pane::Ir));
    assert_eq!(app.location.unwrap().function, second);
    frame(&mut app, &context, vec![key(Key::W, Modifiers::COMMAND)]);
    assert_eq!(app.function_tabs.len(), 1);
    assert_eq!(app.location.unwrap().function, first);
    app.close_function_tab(0);
    assert!(app.location.is_none());
    let output = frame(&mut app, &context, Vec::new());
    assert!(text_center(&output, "No function open", 300.0).is_some());
}

#[test]
fn assembly_shows_a_decode_gap_and_the_resumed_instruction() {
    let image = Image::raw(&[0xd9, 0xf0, 0xc3], Mode::X64, 0x1000).unwrap();
    let mut app = App {
        workspace: Some(
            Workspace::from_image(PathBuf::from("fixture.bin"), image)
                .unwrap()
                .into(),
        ),
        ..App::default()
    };
    app.explorer.reset(app.workspace.as_ref().unwrap());
    app.set_location(Location {
        function: 0x1000,
        address: 0x1000,
    });
    let context = Context::default();
    frame(&mut app, &context, Vec::new());
    let output = frame(&mut app, &context, Vec::new());
    assert!(
        text_center(
            &output,
            "Decode gap at 0x1000 · resume at 0x1002 (encoded length)",
            300.0
        )
        .is_some()
    );
    let resumed = text_center(&output, "ret", 300.0).unwrap();
    let output = click(&mut app, &context, resumed);
    assert_eq!(app.location.map(|location| location.address), Some(0x1002));
    let output = click(
        &mut app,
        &context,
        text_center(&output, "IR", 300.0).unwrap(),
    );
    let output = wait_for_text(
        &mut app,
        &context,
        output,
        "bb_1002:  // Recovered code, incoming state unknown",
        300.0,
    );
    let back = text_center(&output, "Back to gap", 300.0).unwrap();
    let output = click(&mut app, &context, back);
    assert_eq!(app.location.map(|location| location.address), Some(0x1000));
    assert_eq!(app.pane.label().0, "IR");
    assert!(text_center(&output, "Back to gap", 300.0).is_none());
    app.set_location(Location {
        function: 0x1000,
        address: 0x1000,
    });
    let output = frame(&mut app, &context, Vec::new());
    let ir_target = text_center(&output, "0x1002", 300.0).unwrap();
    let output = click(&mut app, &context, ir_target);
    assert!(matches!(app.pane, Pane::Ir));
    assert_eq!(app.location.map(|location| location.address), Some(0x1002));
    let back = text_center(&output, "Back to gap", 300.0).unwrap();
    let output = click(&mut app, &context, back);
    assert_eq!(app.location.map(|location| location.address), Some(0x1000));
    let output = click(
        &mut app,
        &context,
        text_center(&output, "C Pseudocode", 300.0).unwrap(),
    );
    let output = wait_for_text(&mut app, &context, output, "0x1002", 300.0);
    assert!(
        text_center(
            &output,
            "    /* Recovered code. Incoming machine state is unknown. */",
            300.0
        )
        .is_some()
    );
    let c_target = text_center(&output, "0x1002", 300.0).unwrap();
    let output = click(&mut app, &context, c_target);
    assert!(matches!(app.pane, Pane::Pseudocode));
    assert_eq!(app.location.map(|location| location.address), Some(0x1002));
    let back = text_center(&output, "Back to gap", 300.0).unwrap();
    click(&mut app, &context, back);
    assert!(matches!(app.pane, Pane::Pseudocode));
    assert_eq!(app.location.map(|location| location.address), Some(0x1000));
}

#[test]
fn c_resume_scrolls_to_a_block_outside_the_viewport() {
    let mut bytes = vec![
        0x74, 2, // conditional branch to the gap at 0x1004
        0xeb, 5, // jump to the long decoded path at 0x1009
        0xd9, 0xf0, // f2xm1, currently unknown
        0x31, 0xc0, 0xc3, // recovered block at 0x1006
    ];
    for _ in 0..110 {
        bytes.extend([0x83, 0xc0, 1]);
    }
    bytes.push(0xc3);
    let image = Image::raw(&bytes, Mode::X64, 0x1000).unwrap();
    let mut app = App {
        workspace: Some(
            Workspace::from_image(PathBuf::from("fixture.bin"), image)
                .unwrap()
                .into(),
        ),
        ..App::default()
    };
    app.explorer.reset(app.workspace.as_ref().unwrap());
    app.set_location(Location {
        function: 0x1000,
        address: 0x1000,
    });
    let context = Context::default();
    frame(&mut app, &context, Vec::new());
    let output = frame(&mut app, &context, Vec::new());
    let output = click(
        &mut app,
        &context,
        text_center(&output, "C Pseudocode", 300.0).unwrap(),
    );
    let output = wait_for_text(&mut app, &context, output, "0x1006", 300.0);
    assert!(text_center(&output, "loc_1006:", 300.0).is_none());
    let target = text_center(&output, "0x1006", 300.0).unwrap();
    click(&mut app, &context, target);
    let output = frame(&mut app, &context, Vec::new());
    assert!(matches!(app.pane, Pane::Pseudocode));
    assert_eq!(app.location.map(|location| location.address), Some(0x1006));
    assert!(text_center(&output, "loc_1006:", 300.0).is_some());
    let back = text_center(&output, "Back to gap", 300.0).unwrap();
    click(&mut app, &context, back);
    let output = frame(&mut app, &context, Vec::new());
    assert_eq!(app.location.map(|location| location.address), Some(0x1004));
    assert!(text_center(&output, "Decode gap at 0x1004", 300.0).is_some());
}

#[test]
fn editor_shortcuts_find_an_instruction_and_run_a_command() {
    let bytes = [0xe8, 1, 0, 0, 0, 0xc3, 0x90, 0xc3];
    let image = Image::raw(&bytes, Mode::X64, 0x1000).unwrap();
    let mut app = App {
        workspace: Some(
            Workspace::from_image(PathBuf::from("fixture.bin"), image)
                .unwrap()
                .into(),
        ),
        ..App::default()
    };
    app.explorer.reset(app.workspace.as_ref().unwrap());
    app.set_location(Location {
        function: 0x1000,
        address: 0x1000,
    });
    let context = Context::default();
    frame(&mut app, &context, Vec::new());
    let event = |key, modifiers| Event::Key {
        key,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers,
    };

    frame(&mut app, &context, vec![event(Key::P, Modifiers::COMMAND)]);
    assert!(app.palette.is_some());
    frame(&mut app, &context, Vec::new());
    frame(&mut app, &context, vec![Event::Text("0x1007".to_owned())]);
    frame(&mut app, &context, vec![event(Key::Enter, Modifiers::NONE)]);
    assert!(app.palette.is_none());
    assert_eq!(
        app.location,
        Some(Location {
            function: 0x1006,
            address: 0x1007
        })
    );

    frame(
        &mut app,
        &context,
        vec![event(Key::P, Modifiers::COMMAND.plus(Modifiers::SHIFT))],
    );
    frame(&mut app, &context, Vec::new());
    frame(
        &mut app,
        &context,
        vec![Event::Text("show graph".to_owned())],
    );
    frame(&mut app, &context, vec![event(Key::Enter, Modifiers::NONE)]);
    assert!(app.palette.is_none());
    assert!(matches!(app.pane, Pane::Graph));
}

#[test]
fn function_workspace_switches_views_and_follows_reference_targets() {
    let bytes = [
        0x85, 0xff, 0x74, 0x08, 0xe8, 0x0b, 0, 0, 0, 0xeb, 0x08, 0xcc, 0x48, 0x8d, 0x05, 0x0d, 0,
        0, 0, 0xc3, 0x31, 0xc0, 0xc3,
    ];
    let image = Image::raw(&bytes, Mode::X64, 0x1000).unwrap();
    let mut app = App {
        workspace: Some(
            Workspace::from_image(PathBuf::from("fixture.bin"), image)
                .unwrap()
                .into(),
        ),
        ..App::default()
    };
    app.explorer.reset(app.workspace.as_ref().unwrap());
    app.set_location(Location {
        function: 0x1000,
        address: 0x1000,
    });
    let context = Context::default();
    frame(&mut app, &context, Vec::new());
    let output = frame(&mut app, &context, Vec::new());
    assert!(text_center(&output, "test edi, edi", 300.0).is_some());

    let pseudo = text_center(&output, "C Pseudocode", 300.0).unwrap();
    let output = click(&mut app, &context, pseudo);
    assert!(matches!(app.pane, Pane::Pseudocode));
    let output = wait_for_text(
        &mut app,
        &context,
        output,
        "    if ((uint32_t)rdi == 0) {",
        300.0,
    );
    let branch = text_center(&output, "    if ((uint32_t)rdi == 0) {", 300.0).unwrap();
    let output = click(&mut app, &context, branch);
    assert!(matches!(app.pane, Pane::Assembly));
    assert_eq!(app.location.map(|location| location.address), Some(0x1002));
    app.history(true);

    let graph = text_center(&output, "Graph", 300.0).unwrap();
    let output = click(&mut app, &context, graph);
    assert!(matches!(app.pane, Pane::Graph));
    let output = wait_for_text(&mut app, &context, output, "Taken Branch", 300.0);
    let minimap = output
        .shapes
        .iter()
        .find_map(|clipped| match &clipped.shape {
            Shape::Rect(shape)
                if shape.fill == SURFACE && shape.rect.size() == vec2(152.0, 102.0) =>
            {
                Some(shape.rect)
            }
            _ => None,
        })
        .expect("graph minimap");
    let before = text_center(&output, "0x100c", 300.0).unwrap();
    let output = click(&mut app, &context, minimap.center() + vec2(10.0, 0.0));
    assert_eq!(app.location.map(|location| location.address), Some(0x1000));
    let block = text_center(&output, "0x100c", 300.0).unwrap();
    assert!(block.x < before.x - 5.0, "the minimap should pan the graph");
    click(&mut app, &context, block);
    assert!(matches!(app.pane, Pane::Graph));
    assert_eq!(app.location.map(|location| location.address), Some(0x100c));
    let output = click(&mut app, &context, block);
    assert!(matches!(app.pane, Pane::Assembly));
    assert_eq!(app.location.map(|location| location.address), Some(0x100c));
    app.history(true);

    let references = text_center(&output, "Cross-References", 300.0).unwrap();
    let output = click(&mut app, &context, references);
    assert!(matches!(app.pane, Pane::References));
    assert!(text_center(&output, "Outgoing  4", 300.0).is_some());
    let callee = text_center(&output, "0x0000000000001014", 550.0).unwrap();
    click(&mut app, &context, callee);
    assert!(matches!(app.pane, Pane::Assembly));
    assert_eq!(
        app.location,
        Some(Location {
            function: 0x1014,
            address: 0x1014
        })
    );

    app.history(true);
    assert_eq!(
        app.location,
        Some(Location {
            function: 0x1000,
            address: 0x1000
        })
    );
    app.history(false);
    assert_eq!(app.location.map(|location| location.function), Some(0x1014));
    frame(&mut app, &context, vec![key(Key::F, Modifiers::COMMAND)]);
    frame(&mut app, &context, vec![Event::Text("0x1000".to_owned())]);
    frame(&mut app, &context, vec![key(Key::Enter, Modifiers::NONE)]);
    assert_eq!(app.location.map(|location| location.function), Some(0x1000));
}

#[test]
fn binary_search_opens_from_its_shortcut_and_jumps_to_an_instruction() {
    let image = Image::raw(&[0x31, 0xc0, 0x90, 0xc3], Mode::X64, 0x1000).unwrap();
    let mut app = App {
        workspace: Some(
            Workspace::from_image(PathBuf::from("fixture.bin"), image)
                .unwrap()
                .into(),
        ),
        ..App::default()
    };
    app.explorer.reset(app.workspace.as_ref().unwrap());
    app.set_location(Location {
        function: 0x1000,
        address: 0x1000,
    });
    let context = Context::default();
    frame(&mut app, &context, Vec::new());
    frame(
        &mut app,
        &context,
        vec![key(Key::F, Modifiers::COMMAND.plus(Modifiers::SHIFT))],
    );
    assert!(matches!(app.sidebar, Sidebar::Search));
    frame(&mut app, &context, vec![Event::Text("NOP".to_owned())]);
    let mut output = frame(&mut app, &context, vec![key(Key::Enter, Modifiers::NONE)]);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let result = loop {
        if let Some(result) = text_center_between(&output, "nop", 50.0, 340.0) {
            break result;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "search result did not appear"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
        output = frame(&mut app, &context, Vec::new());
    };
    let output = click(&mut app, &context, result);
    assert_eq!(app.location.map(|location| location.address), Some(0x1002));
    assert!(text_center_between(&output, "Incoming references (0)", 50.0, 340.0).is_some());
}

#[test]
fn aarch64_listing_and_pseudocode_show_the_same_named_call() {
    let bytes: Vec<_> = [0x9400_0002_u32, 0xd65f_03c0, 0xd65f_03c0]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    let image = Image::raw(&bytes, Mode::Arm64, 0x1000).unwrap();
    let mut app = App {
        workspace: Some(
            Workspace::from_image(PathBuf::from("fixture.bin"), image)
                .unwrap()
                .into(),
        ),
        ..App::default()
    };
    app.explorer.reset(app.workspace.as_ref().unwrap());
    app.set_location(Location {
        function: 0x1000,
        address: 0x1000,
    });
    let context = Context::default();
    frame(&mut app, &context, Vec::new());
    let output = frame(&mut app, &context, Vec::new());
    assert!(text_center(&output, "AArch64 / Native", 300.0).is_some());
    assert!(text_center(&output, "bl #0x1008  ; sub_1008", 300.0).is_some());
    let tab = text_center(&output, "C Pseudocode", 300.0).unwrap();
    let output = click(&mut app, &context, tab);
    assert!(matches!(app.pane, Pane::Pseudocode));
    let output = wait_for_text(&mut app, &context, output, "    __call(sub_1008);", 350.0);
    let line = text_center(&output, "    __call(sub_1008);", 350.0).unwrap();
    click(&mut app, &context, line);
    assert_eq!(app.location.map(|location| location.address), Some(0x1000));
}

#[test]
fn riscv_pseudocode_tab_displays_a_folded_return() {
    let bytes = [0x1d, 0x45, 0x82, 0x80]; // c.li a0, 7; c.jr ra
    let image = Image::raw(&bytes, Mode::RiscV64, 0x1000).unwrap();
    let mut app = App {
        workspace: Some(
            Workspace::from_image(PathBuf::from("fixture.bin"), image)
                .unwrap()
                .into(),
        ),
        ..App::default()
    };
    app.explorer.reset(app.workspace.as_ref().unwrap());
    app.set_location(Location {
        function: 0x1000,
        address: 0x1000,
    });
    let context = Context::default();
    frame(&mut app, &context, Vec::new());
    let output = frame(&mut app, &context, Vec::new());
    let tab = text_center(&output, "C Pseudocode", 300.0).unwrap();
    let output = click(&mut app, &context, tab);
    assert!(matches!(app.pane, Pane::Pseudocode));
    wait_for_text(&mut app, &context, output, "    return 0x7ULL;", 350.0);
}

#[test]
fn split_view_navigation_keeps_both_editors_open() {
    let bytes = [
        0x85, 0xff, 0x74, 0x06, 0xb8, 0x01, 0, 0, 0, 0xc3, 0x31, 0xc0, 0xc3,
    ];
    let image = Image::raw(&bytes, Mode::X64, 0x1000).unwrap();
    let mut app = App {
        workspace: Some(
            Workspace::from_image(PathBuf::from("fixture.bin"), image)
                .unwrap()
                .into(),
        ),
        ..App::default()
    };
    app.explorer.reset(app.workspace.as_ref().unwrap());
    app.set_location(Location {
        function: 0x1000,
        address: 0x1000,
    });
    let context = Context::default();
    frame(&mut app, &context, Vec::new());
    let output = frame(&mut app, &context, Vec::new());
    let tab = text_center(&output, "Split View", 300.0).unwrap();
    let output = click(&mut app, &context, tab);
    assert!(matches!(app.pane, Pane::Split));
    assert!(text_center_between(&output, "test edi, edi", 300.0, 750.0).is_some());
    let output = wait_for_text(
        &mut app,
        &context,
        output,
        "    if ((uint32_t)rdi == 0) {",
        670.0,
    );
    let branch = text_center(&output, "    if ((uint32_t)rdi == 0) {", 670.0).unwrap();
    click(&mut app, &context, branch);
    assert_eq!(app.location.map(|location| location.address), Some(0x1002));
    assert!(matches!(app.pane, Pane::Split));
}

#[test]
fn ir_rows_navigate_to_the_original_instruction() {
    let bytes = [0x85, 0xff, 0x74, 0x01, 0xc3, 0xc3];
    let image = Image::raw(&bytes, Mode::X64, 0x1000).unwrap();
    let mut app = App {
        workspace: Some(
            Workspace::from_image(PathBuf::from("fixture.bin"), image)
                .unwrap()
                .into(),
        ),
        ..App::default()
    };
    app.explorer.reset(app.workspace.as_ref().unwrap());
    app.set_location(Location {
        function: 0x1000,
        address: 0x1000,
    });
    let context = Context::default();
    frame(&mut app, &context, Vec::new());
    let output = frame(&mut app, &context, Vec::new());
    let tab = text_center(&output, "IR", 300.0).unwrap();
    let output = click(&mut app, &context, tab);
    assert!(matches!(app.pane, Pane::Ir));
    let branch = "branch (uint32_t)rdi == 0, bb_1005, bb_1004";
    let output = wait_for_text(&mut app, &context, output, branch, 350.0);
    let row = text_center(&output, branch, 350.0).unwrap();
    click(&mut app, &context, row);
    assert!(matches!(app.pane, Pane::Assembly));
    assert_eq!(app.location.map(|location| location.address), Some(0x1002));
}

fn key(key: Key, modifiers: Modifiers) -> Event {
    Event::Key {
        key,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers,
    }
}

fn frame(app: &mut App, context: &Context, events: Vec<Event>) -> FullOutput {
    context.run(
        RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1120.0, 700.0))),
            events,
            ..Default::default()
        },
        |context| {
            app.render(context);
        },
    )
}

fn click(app: &mut App, context: &Context, pos: Pos2) -> FullOutput {
    mouse_click(app, context, pos, PointerButton::Primary)
}

fn mouse_click(app: &mut App, context: &Context, pos: Pos2, button: PointerButton) -> FullOutput {
    frame(app, context, vec![Event::PointerMoved(pos)]);
    for pressed in [true, false] {
        frame(
            app,
            context,
            vec![Event::PointerButton {
                pos,
                button,
                pressed,
                modifiers: Modifiers::NONE,
            }],
        );
    }
    frame(app, context, Vec::new())
}

fn wait_for_text(
    app: &mut App,
    context: &Context,
    mut output: FullOutput,
    text: &str,
    min_x: f32,
) -> FullOutput {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while text_center(&output, text, min_x).is_none() {
        assert!(
            std::time::Instant::now() < deadline,
            "expected {text:?} after the view finished loading"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
        output = frame(app, context, Vec::new());
    }
    output
}

fn text_center(output: &FullOutput, text: &str, min_x: f32) -> Option<Pos2> {
    text_center_between(output, text, min_x, f32::INFINITY)
}

fn text_center_between(output: &FullOutput, text: &str, min_x: f32, max_x: f32) -> Option<Pos2> {
    output.shapes.iter().find_map(|clipped| {
        let Shape::Text(shape) = &clipped.shape else {
            return None;
        };
        let center = shape.pos + shape.galley.size() / 2.0;
        (shape.galley.text() == text
            && center.x > min_x
            && center.x < max_x
            && clipped.clip_rect.contains(center))
        .then_some(center)
    })
}
