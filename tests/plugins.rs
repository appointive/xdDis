use xddis::{
    analysis::{Options, analyze},
    image::{Image, Mode},
    plugins::{Plugin, PluginInput, Severity},
};

fn input() -> PluginInput {
    let image = Image::raw(&[0xff, 0xd0, 0xff, 0xe3], Mode::X64, 0x4000).unwrap();
    let report = analyze(&image, &[], Options::default()).unwrap();
    PluginInput::for_function(&report, image.mode, 0x4000).unwrap()
}

fn source(body: &str) -> String {
    format!(
        r#"(module
      (@custom "xddis.plugin" "{{\"api_version\":1,\"id\":\"test\",\"name\":\"Test\",\"version\":\"1.0\",\"description\":\"Test plugin.\"}}")
      {body})"#
    )
}

#[test]
fn bundled_plugin_reports_mapped_indirect_transfers() {
    let output = Plugin::builtin().unwrap().run(input()).unwrap();
    assert_eq!(output.findings.len(), 2);
    assert_eq!(output.findings[0].address, Some(0x4000));
    assert_eq!(output.findings[0].severity, Severity::Info);
    assert_eq!(output.findings[1].address, Some(0x4002));
    assert!(!output.truncated);
}

#[test]
fn plugin_can_read_the_snapshot_and_emit_only_in_scope() {
    let source = source(
        r#"
      (import "xddis_v1" "read_input" (func $read (param i32 i32) (result i32)))
      (import "xddis_v1" "emit" (func $emit (param i32 i64 i32 i32) (result i32)))
      (memory (export "memory") 1)
      (data (i32.const 8192) "Snapshot read")
      (func (export "run")
        (local $size i32)
        (local.set $size (call $read (i32.const 0) (i32.const 0)))
        (if (i32.le_s (local.get $size) (i32.const 0)) (then unreachable))
        (if (i32.ne (call $read (i32.const 0) (local.get $size)) (local.get $size)) (then unreachable))
        (if (i32.ne (i32.load8_u (i32.const 0)) (i32.const 123)) (then unreachable))
        (if (i32.ne (call $read (i32.const 0) (local.get $size)) (i32.const -1)) (then unreachable))
        (if (i32.ne (call $emit (i32.const 0) (i64.const 32768) (i32.const 8192) (i32.const 13)) (i32.const -1)) (then unreachable))
        (drop (call $emit (i32.const 0) (i64.const 16384) (i32.const 8192) (i32.const 13))))
    "#,
    );
    let output = Plugin::parse(source.as_bytes())
        .unwrap()
        .run(input())
        .unwrap();
    assert_eq!(output.findings.len(), 1);
    assert_eq!(output.findings[0].message, "Snapshot read");
    assert_eq!(output.findings[0].address, Some(0x4000));
}

#[test]
fn plugin_host_rejects_unknown_imports_and_caps_execution_resources() {
    let external = source(
        r#"
      (import "wasi_snapshot_preview1" "fd_read" (func))
      (memory (export "memory") 1)
      (func (export "run"))
    "#,
    );
    let error = Plugin::parse(external.as_bytes()).err().unwrap();
    assert!(format!("{error:#}").contains("Unsupported plugin import"));

    let loop_forever = source(
        r#"
      (memory (export "memory") 1)
      (func (export "run") (loop $forever (br $forever)))
    "#,
    );
    let error = Plugin::parse(loop_forever.as_bytes())
        .unwrap()
        .run(input())
        .unwrap_err();
    assert!(format!("{error:#}").contains("fuel"));

    let too_much_memory = source(
        r#"
      (memory (export "memory") 257)
      (func (export "run"))
    "#,
    );
    let error = Plugin::parse(too_much_memory.as_bytes())
        .unwrap()
        .run(input())
        .unwrap_err();
    assert!(format!("{error:#}").contains("resource limits"));
}
