use super::*;
use egui::{Event, FullOutput, PointerButton, Pos2, RawInput, Rect, Shape};
use xddis::image::Image;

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
fn aarch64_listing_renders_named_targets_and_explains_pseudocode_scope() {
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
    assert!(text_center(&output, "C pseudocode for x86 and x86-64", 300.0).is_some());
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
    frame(app, context, vec![Event::PointerMoved(pos)]);
    for pressed in [true, false] {
        frame(
            app,
            context,
            vec![Event::PointerButton {
                pos,
                button: PointerButton::Primary,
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
